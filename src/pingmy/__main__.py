"""Allow running via `python -m pingmy`."""

import sys

from pingmy.cli import main

if __name__ == "__main__":
    sys.exit(main())
