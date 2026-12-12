"""Allow `python3 -m torveil`."""
import sys
from .app import main

if __name__ == "__main__":
    sys.exit(main())
