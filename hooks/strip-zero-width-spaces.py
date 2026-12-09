#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Bojan Čekrlić
# SPDX-License-Identifier: MPL-2.0
#
# hooks/strip-zero-width-spaces.py FILE...: delete every U+200B (ZERO WIDTH SPACE)
# from the files pre-commit passes. Nothing else is touched: not U+200C or
# U+200D (meaningful in Persian, Indic scripts and emoji), not U+2060, not a
# U+FEFF byte-order mark. A file with no U+200B is never opened for writing; a
# file that is not UTF-8 is left alone with a warning. Exits 1 when it changed
# a file, like the other fixer hooks, so the commit stops and you re-stage.
import os
import sys

ZWSP = "\u200b".encode("utf-8")  # e2 80 8b; UTF-8 is self-synchronising, so a byte match is a character match


def strip(path):
    """Return True when the file held U+200B and was rewritten."""
    if os.path.islink(path):
        return False
    with open(path, "rb") as f:
        data = f.read()
    if ZWSP not in data:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        print(f"warning: {path}: not UTF-8, left alone", file=sys.stderr)
        return False
    with open(path, "wb") as f:  # in place: keeps mode and ownership
        f.write(data.replace(ZWSP, b""))
    return True


def main(paths):
    changed = False
    for path in paths:
        try:
            if strip(path):
                print(f"stripped zero-width spaces: {path}")
                changed = True
        except OSError as e:
            print(f"warning: {path}: {e}", file=sys.stderr)
    return 1 if changed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
