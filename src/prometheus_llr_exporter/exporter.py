# stdlib
from logging import getLogger
from pathlib import Path
from time import sleep

# dependencies
from prometheus_client import Gauge, start_http_server
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

# local
from .parser import UTmpRecord, UTmpRecordType, utmpx

logger = getLogger(__name__)

CONNECTED_USERS = Gauge("connected_users", "Connected users", ["user", "host", "line", "pid"])


class UtmpHandler(FileSystemEventHandler):
    """Use :manpage:`inotify(7)` to watch :manpage:`utmp(5)` and expose its data as Prometheus metrics."""

    utmp_filename: str
    active_sessions: set

    def __init__(self, filename: str = "utmp"):
        logger.info("utmphandler for: %s", filename)
        self.utmp_filename = filename
        self.active_sessions = set()

    def on_modified(self, event):
        # We only care about the specific utmp file
        if event.src_path.endswith(self.utmp_filename):
            logger.info(f"Detected change in {event.src_path}. Re-parsing...")
            self.parse_utmp(event.src_path)

    def parse_utmp(self, filepath: str):
        logger.info("parsing: %s", filepath)
        current_sessions = set()
        try:
            with open(filepath, "rb") as fp:
                while True:
                    chunk = fp.read(utmpx.size)
                    if len(chunk) != utmpx.size:
                        break
                    try:
                        record = UTmpRecord.unpack(chunk)
                    except Exception:
                        continue

                    if record.type == UTmpRecordType.user_process:
                        host_ip = record.host
                        if record.addr_v6:
                            host_ip = str(record.addr_v6.ipaddress())

                        session_key = (record.user, host_ip, record.line, str(record.pid))
                        current_sessions.add(session_key)
                        CONNECTED_USERS.labels(*session_key).set(1)

            # Remove metrics for sessions that are gone
            for session_key in self.active_sessions - current_sessions:
                CONNECTED_USERS.remove(*session_key)

            self.active_sessions = current_sessions
            logger.info(f"Updated metrics. Active sessions: {len(self.active_sessions)}")

        except Exception as e:
            logger.error(f"Failed to parse utmp file: {e}")


def watch_parse(file="/var/run/utmp", addr="0.0.0.0", port=9090):
    start_http_server(port, addr)
    logger.info(f"Prometheus exporter started on port {addr}:{port}")

    # it is important to resolve because `parent` can be a symlink and will not get inotify events
    path = Path(file).resolve()
    event_handler = UtmpHandler(path.name)

    # Initial parse
    if path.exists():
        event_handler.parse_utmp(str(path))

    observer = Observer()
    observer.schedule(event_handler, str(path.parent), recursive=False)
    observer.start()

    try:
        while True:
            sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
