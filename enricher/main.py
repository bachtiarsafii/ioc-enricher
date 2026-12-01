"""Entry point: python -m enricher.core [indicators...]"""

import sys

from .core import main

if __name__ == "__main__":
    sys.exit(main())
