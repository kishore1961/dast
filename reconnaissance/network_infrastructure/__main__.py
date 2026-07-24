## __main__.py
#
# Enables `python -m reconnaissance.network_infrastructure ...`

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
