"""Allow the tool to be run with ``python -m loganalyser``."""

import sys

from loganalyser.cli import main

if __name__ == "__main__":
    sys.exit(main())
