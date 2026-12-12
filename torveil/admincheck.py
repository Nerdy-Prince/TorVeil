#!/usr/bin/env python3
"""Tiny root helper whose only job is to *prove* administrator rights work.

TorVeil asks for the password once, at launch, so the dialog appears when the
user opens the app instead of popping up later, mid-connection.  Asking
through a named helper (rather than ``/bin/true``) makes the polkit dialog say
something meaningful — the user sees *which* program wants rights and why.

It does nothing privileged: it prints a single word and exits.  The real
privileged operations remain ``torveil.tunnelctl`` (firewall) and
``torveil.policyctl`` (browser policy).
"""

from __future__ import annotations

import argparse
import os
import sys


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="torveil.admincheck")
    ap.add_argument("--why", default="Grant TorVeil permission to set up the "
                                     "Tor tunnel and browser settings.")
    args = ap.parse_args(argv)

    if os.geteuid() != 0:
        print("not running as root", file=sys.stderr)
        return 1

    # Nothing is changed here on purpose.
    print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())