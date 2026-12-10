import sys

from internet_guard.update_install import worker_main


if __name__ == "__main__":
    raise SystemExit(worker_main(sys.argv[1]) if len(sys.argv) == 2 else 1)
