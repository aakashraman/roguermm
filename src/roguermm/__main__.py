"""python -m roguermm, and the entry point of the standalone roguermm.exe (PyInstaller runs this file as a script,
so the import is absolute)."""

import sys

from roguermm.cli import main

sys.exit(main())
