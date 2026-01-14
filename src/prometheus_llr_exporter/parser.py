"""Parse Linux [buw]tmp files

.. Note::
   Pure-Python, using only the stdlib.
   Support only Linux utmpx format.

Resources:
* :manpage:`utmpx(5)`
* https://github.com/util-linux/util-linux/blob/v2.41.3/login-utils/
"""

# stdlib
from collections import namedtuple
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from ipaddress import IPv4Address, IPv6Address
from logging import getLogger
from os import R_OK, SEEK_END, access
from pwd import getpwnam
from socket import htonl
from struct import Struct
from time import time

logger = getLogger(__name__)
UCHUNKSIZE = 16_384  #: How much we read at once.
utmpx = Struct("hi32s4s32s256shhiii4i20s")  #: :manpage:`utmpx(5)`


class _UT(
    namedtuple(
        "_UT",
        (
            "type",
            "pid",
            "line",
            "id",
            "user",
            "host",
            "exit0",
            "exit1",
            "session",
            "sec",
            "usec",
            "addr0",
            "addr1",
            "addr2",
            "addr3",
            "unused",
        ),
    )
):
    """Represent the raw value of the unpacked utmp record."""


class R(Enum):
    """Types of listing"""

    crash = 1  #: No logout record, system boot in between
    down = 2  #: System brought down in decent way
    normal = 3  #: Normal
    now = 4  #: Still logged in
    reboot = 5  #: Reboot record.
    reboot_crash = 6  #: Reboot record without matching shutdown
    phantom = 7  #: No logout record but session is stale.
    timechange = 8  #: NEW_TIME or OLD_TIME


class UTmpRecordType(Enum):
    """https://man7.org/linux/man-pages/man5/utmpx.5.html"""

    empty = 0
    run_lvl = 1
    boot_time = 2
    new_time = 3
    old_time = 4
    init_process = 5
    login_process = 6
    user_process = 7
    dead_process = 8
    accounting = 9
    shutdown_time = 254  #: from https://github.com/util-linux/util-linux/blob/v2.41.3/login-utils/last.c#L62


@dataclass(repr=False, frozen=True, slots=True)
class UtTv:
    """Time entry was made"""

    sec: int  #: Seconds
    usec: int  #: Microseconds

    def __float__(self):
        return self.sec + self.usec * 1_000_000

    def __repr__(self):
        return f"{self.sec}.{self.usec}"

    def __str__(self):
        return self.datetime(True, timezone.utc).isoformat()

    def __bool__(self):
        return not self.sec and not self.usec

    def datetime(self, usec=False, tz=None):
        dt = datetime.fromtimestamp(self.sec)
        if usec:
            dt = dt.replace(microsecond=self.usec)
        if isinstance(tz, (None, timezone)):
            dt = dt.astimezone(tz)
        return dt

    @classmethod
    def now(cls):
        t = time()
        return cls(int(t), int(t % 1 * 1_000_000))


@dataclass(repr=False, frozen=True, slots=True)
class ExitStatus:
    """Exit status of a process marked as DEAD_PROCESS; not used by Linux :manpage:`init(1)`"""

    termination: int  #: Process termination status
    exit: int  #: Process exit status

    def __repr__(self):
        return f"{self.termination}/{self.exit}"


class AddrV6(namedtuple("AddrV6", ("a", "b", "c", "d"))):
    """Internet address of remote host; IPv4 address uses just ut_addr_v6[0]"""

    _struct = Struct("@4i")

    def __bytes__(self):
        return self._struct.pack(*self)

    def __int__(self):
        return int.from_bytes(self, "big")

    def __bool__(self):
        return self != (0, 0, 0, 0)

    def __repr__(self):
        return str(self.ipaddress()) if self else "-"

    def ipaddress(self):
        # IPv4 or IPv6 ?
        # 1. If last 3 4bytes are 0, must be IPv4
        # 2. If IPv6 in IPv4, handle as IPv4
        # 3. Anything else is IPv6
        mapped = not self[0] and not self[1] and self[2] == 0xFFFF
        if mapped or (self[1] == 0 and self[2] == 0 and self[3] == 0):
            # IPv4
            return IPv4Address(htonl(self[3] if mapped else self[0]))
        else:
            # IPv6
            return IPv6Address(bytes(self))


@dataclass(slots=True)
class UTmpRecord:
    type: UTmpRecordType
    pid: int
    line: str  #: Device name of tty - "/dev/"
    id: str  #: Terminal name suffix, or inittab(5) ID
    user: str
    host: str
    exit: ExitStatus
    session: int
    tv: UtTv
    addr_v6: AddrV6

    @property
    def addr(self):
        return self.addr_v6[0]

    @classmethod
    def unpack(cls, buffer):
        (
            ut_type,
            ut_pid,
            ut_line,
            ut_id,
            ut_user,
            ut_host,
            ut_exit0,
            ut_exit1,
            ut_session,
            ut_sec,
            ut_usec,
            ut_addr0,
            ut_addr1,
            ut_addr2,
            ut_addr3,
            ut_unused,
        ) = utmpx.unpack(buffer)
        ut_line = ut_line.rstrip(b"\0").decode()
        ut_id = ut_id.rstrip(b"\0").decode()
        ut_user = ut_user.rstrip(b"\0").decode()
        ut_host = ut_host.rstrip(b"\0").decode()
        # fix type, ref: https://github.com/util-linux/util-linux/blob/v2.41.3/login-utils/last.c#L750
        if ut_line and ut_line[0] == "~":
            match ut_user:
                case "shutdown":
                    ut_type = UTmpRecordType.shutdown_time
                case "reboot":
                    ut_type = UTmpRecordType.boot_time
                case "runlevel":
                    ut_type = UTmpRecordType.run_lvl
        else:
            if ut_type != UTmpRecordType.dead_process.value and ut_user and ut_line and ut_user != "LOGIN":
                # logger.warning("For stupid old applications that don't fill in ut_type correctly.")
                ut_type = UTmpRecordType.user_process.value
            if not ut_user:
                # logger.warning("Even worse, applications that write ghost entries: ut_type set to USER_PROCESS but empty ut_user...")
                ut_type = UTmpRecordType.dead_process.value
            if ut_user == "date":
                # logger.info("Clock change.")
                if ut_line and ut_line[0] == "|":
                    ut_type = UTmpRecordType.old_time.value
                elif ut_line and ut_line[0] == "{":
                    ut_type = UTmpRecordType.new_time.value

        return cls(
            UTmpRecordType(ut_type),
            ut_pid,
            ut_line,
            ut_id,
            ut_user,
            ut_host,
            ExitStatus(ut_exit0, ut_exit1),
            ut_session,
            UtTv(ut_sec, ut_usec),
            AddrV6(ut_addr0, ut_addr1, ut_addr2, ut_addr3),
        )


@dataclass
class LastControl:
    lastb: bool  #: Is this command 'lastb'
    extended: bool  #: lots of info
    showhost: bool  #: show hostname
    altlist: bool  #: hostname at the end
    usedns: bool  #: use DNS to lookup the hostname
    useip: bool  #: print IP address in number format
    name_len: int  #: number of login name characters to print
    domain_len: int  #: number of domain name characters to print
    maxrecs: int  #: maximum number of records to list
    show: list[str]  #: match search list
    boot_time: UtTv  #: system boot time
    since: UtTv  #: at what time to start displaying the file
    until: UtTv  #: at what time to stop displaying the file
    present: UtTv  #: who where present at time_t
    time_fmt: int  #: time format
    separator: str  #: output separator
    fullnames_mode: bool


def is_phantom(ctl: LastControl, ut: UTmpRecord) -> bool:
    ret = False
    if ut.tv.sec < ctl.boot_time.sec:
        return True
    try:
        pw = getpwnam(ut.user)
    except KeyError:
        return True
    path = f"/proc/{ut.pid}/loginuid"
    if access(path, R_OK):
        try:
            with open(path, "rb") as f:
                fd = int(f.read())
            if fd == 0xFFFFFFFF:
                # not set
                return True
            if fd != pw.pw_uid:
                return True
        except:
            return True
    else:
        p = f"/dev/{ut.line}"
    return ret


def read_wtmp_reverse(filename: str):
    """Generator that yields UTmpRecords from the end of the file to the beginning."""
    record_size = utmpx.size
    with open(filename, "rb", UCHUNKSIZE) as fp:
        # Seek to end
        fp.seek(0, SEEK_END)
        file_size = fp.tell()

        # Calculate number of records
        position = file_size

        while position >= record_size:
            position -= record_size
            fp.seek(position)
            chunk = fp.read(record_size)
            if len(chunk) == record_size:
                yield UTmpRecord.unpack(chunk)


def process_wtmp_file(filename: str, ctl: LastControl):
    ut: UTmpRecord  #: Current utmp entry
    # ulist maps a tty line (str) to a list of records (stack) seen so far (which are future events)
    ulist: dict[str, list[UTmpRecord]] = {}
    lastboot: UtTv = UtTv(0, 0)  #: Last boot time
    lastrch: UtTv  #: Last runlevel change
    lastdown: UtTv  #: Last downtime
    begintime: UtTv  #: When wtmp begins
    whydown = 0  #: Why we went down, crash or shutdown

    st = None  #: To stat the [uw]tmp file
    quit = 0  #: Flag
    down = 0  #: Down flag

    lastdate = currentdate = lastrch = lastdown = UtTv.now()

    # In C logic (last.c), we iterate backwards.
    for ut in read_wtmp_reverse(filename):
        if ctl.lastb:
            # quit = list(ctl, &ut, ut.ut_tv.tv_sec, R_NORMAL);
            continue

        match ut.type:
            case UTmpRecordType.shutdown_time:
                lastdown = ut.tv
                down = 1
                # print("shutdown time")

            case UTmpRecordType.old_time | UTmpRecordType.new_time:
                pass  # print("time change", "new" if ut.type == UTmpRecordType.new_time else "old", "time")

            case UTmpRecordType.boot_time:
                # print("system boot")
                lastboot = ut.tv
                down = 1
                # If we hit a boot time, any open sessions in ulist that haven't been matched
                # might be phantom or crashed, but usually boot_time acts as a barrier.

            case UTmpRecordType.run_lvl:
                x = ut.pid & 255
                # print(f"(to level {x:c})", x)
                if x == 0x30 or x == 0x36:  # '0' or '6'
                    lastdown = ut.tv
                    down = 1
                    ut = dataclass.replace(ut, type=UTmpRecordType.shutdown_time)
                lastrch = ut.tv

            case UTmpRecordType.user_process:
                # This is a LOGIN. We look for a corresponding LOGOUT (Dead process) in ulist.
                # ulist contains events that happened *after* this login.

                matched_logout = None
                if ut.line in ulist and ulist[ut.line]:
                    # We found a logout record for this line
                    matched_logout = ulist[ut.line].pop(0)  # Pop the 'first' (most recent in reverse) match
                    if not ulist[ut.line]:
                        del ulist[ut.line]

                if matched_logout:
                    # We have a pair: Login (ut) and Logout (matched_logout)
                    # print(f"Session: {ut.user} on {ut.line} from {ut.tv} to {matched_logout.tv}")
                    print("list1:", R.normal)
                    pass  # Call list() here with R.normal
                else:
                    # No logout found.
                    c = 0
                    if not lastboot:
                        c = R.now
                        if is_phantom(ctl, ut):
                            c = R.phantom
                    else:
                        c = whydown
                    # print(f"Session: {ut.user} on {ut.line} status {c}")
                    pass  # Call list() here with c
                    print("list:", c)

            case UTmpRecordType.dead_process:
                # This is a LOGOUT. Store it to match with a preceding LOGIN.
                if ut.line not in ulist:
                    ulist[ut.line] = []
                ulist[ut.line].append(ut)
