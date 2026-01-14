# stdlib
from argparse import ArgumentParser
from logging import DEBUG, FATAL, basicConfig, getLogger

# local
from .exporter import watch_parse

logger = getLogger(__name__)


def parse_args():
    parser = ArgumentParser(description="Prometheus exporter for info about SSH sessions")
    parser.add_argument("-q", "--quiet", action="store_const", const=0, default=2, dest="verbose")
    parser.add_argument("-v", "--verbose", action="count")

    parser.add_argument("-l", "--addr", type=str, default="0.0.0.0", help="Hostname to bind to")
    parser.add_argument("-p", "--port", type=int, default=9090, help="Port for the server to listen to")
    parser.add_argument("-f", "--file", default="/var/run/utmp")

    args = parser.parse_args()
    loglevel = max(DEBUG, min(args.verbose * 10, FATAL))
    basicConfig(format="%(levelname)s: %(message)s", level=loglevel)
    return args


def main():
    args = parse_args()

    watch_parse(args.file, args.addr, args.port)
