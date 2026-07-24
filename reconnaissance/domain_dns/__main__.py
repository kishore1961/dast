## __main__.py
#
# Enables `python -m reconnaissance.domain_dns ...`

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
