"""Enable ``python -m bastion`` as an alias for the ``bastion`` console script."""

from __future__ import annotations

import sys

from bastion.cli import main

if __name__ == "__main__":
    sys.exit(main())
