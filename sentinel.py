import argparse

from sentinel import __version__
from sentinel.commands import run, run_once
from sentinel.database import initialize
from sentinel.display import banner


def main():
    parser = argparse.ArgumentParser(description="AERION Sentinel local network diagnostics")
    parser.add_argument("-c", "--command", help="Run a single read-only command and exit")
    parser.add_argument(
        "--authorize",
        action="store_true",
        help="Explicitly authorize risky one-shot commands (use with care)",
    )
    args = parser.parse_args()

    initialize()
    if args.command:
        raise SystemExit(run_once(args.command, authorized=args.authorize))

    banner(__version__)
    run()


if __name__ == "__main__":
    main()


# Author: nastylex
