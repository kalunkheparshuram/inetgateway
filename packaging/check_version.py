
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fail unless source version, newest numbered CHANGELOG entry and optional git tag agree.
Usage: check_version.py [vX.Y.Z]
"""
import os
import re
import sys

root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

with open(os.path.join(root, "inetgateway.py"), encoding="utf-8") as f:
    src = f.read()

version_match = re.search(r'^__version__ = "([^"]+)"', src, re.M)
if not version_match:
    print("Version check FAILED: __version__ not found")
    sys.exit(1)

version = version_match.group(1)

with open(os.path.join(root, "CHANGELOG.md"), encoding="utf-8") as f:
    log = f.read()

# Ignore Unreleased and find the newest numbered version.
entries = re.findall(r"^## \[([^\]]+)\]", log, re.M)
latest = next(
    (entry for entry in entries if entry.lower() != "unreleased"),
    None
)

problems = []

if latest != version:
    problems.append(
        "CHANGELOG.md newest numbered entry is %r "
        "but inetgateway.py says %r" % (latest, version)
    )

if len(sys.argv) > 1:
    tag = sys.argv[1]
    if tag.startswith("v"):
        tag = tag[1:]

    if tag != version:
        problems.append(
            "tag %r does not match version %r" % (sys.argv[1], version)
        )

if problems:
    print("Version check FAILED:\n  " + "\n  ".join(problems))
    sys.exit(1)

print("Version OK:", version)
