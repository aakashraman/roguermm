"""The RogueRMM banner. Shown in --help, and at the start of a run on an interactive terminal only.

Never printed to stdout during a run (JSON stays machine-readable), never when stderr is piped or redirected, and
never with -q or ROGUERMM_NO_BANNER=1. Rendered once with figlet's "slant" font and stored as text, so there is no
runtime dependency.
"""

from __future__ import annotations

import os
import sys

from . import SUBTITLE, __version__

ART = r"""
    ____                         ____  __  _____  ___
   / __ \____  ____ ___  _____  / __ \/  |/  /  |/  /
  / /_/ / __ \/ __ `/ / / / _ \/ /_/ / /|_/ / /|_/ /
 / _, _/ /_/ / /_/ / /_/ /  __/ _, _/ /  / / /  / /
/_/ |_|\____/\__, /\__,_/\___/_/ |_/_/  /_/_/  /_/
            /____/
"""


def banner() -> str:
    """The art plus one short line: the tool is the headline, not a long title."""
    return f"{ART.strip(chr(10))}\n   {SUBTITLE}   v{__version__}\n"


def show_banner(quiet: bool = False) -> None:
    """Print the banner to stderr, but only for a person at a terminal."""
    if quiet or os.environ.get("ROGUERMM_NO_BANNER"):
        return
    stream = sys.stderr
    try:
        interactive = stream.isatty()
    except (AttributeError, ValueError):
        interactive = False
    if interactive:
        print(banner(), file=stream)
