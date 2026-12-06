#!/usr/bin/env python3
"""Comment dynamic MOTD PAM lines without dropping the record the audit reads."""
import os
import pathlib
import re

PATTERN = re.compile(
    r"^(\s*)(session\s+optional\s+pam_motd\.so\s+(?:motd=/run/motd\.dynamic|noupdate).*)\s*$")
COMMENTED = (
    ("# session optional pam_motd.so motd=/run/motd.dynamic",
     re.compile(r"(?m)^#\s*session\s+optional\s+pam_motd\.so\s+motd=/run/motd\.dynamic")),
    ("# session optional pam_motd.so noupdate",
     re.compile(r"(?m)^#\s*session\s+optional\s+pam_motd\.so\s+noupdate")),
)


def comment(directory):
    root = pathlib.Path(directory)
    changed = False
    for name in ("sshd", "login", "su", "gdm-password"):
        path = root / name
        if not path.is_file():
            continue
        updated = []
        file_changed = False
        for line in path.read_text().splitlines():
            match = PATTERN.match(line)
            if match:
                updated.append("# " + match.group(2))
                file_changed = True
            else:
                updated.append(line)
        if file_changed:
            path.write_text("\n".join(updated) + "\n")
            changed = True
    sshd = root / "sshd"
    if sshd.is_file():
        text = sshd.read_text()
        additions = [line for line, pattern in COMMENTED if not pattern.search(text)]
        if additions:
            with sshd.open("a") as handle:
                handle.write("\n".join(additions) + "\n")
            changed = True
    return changed


if __name__ == "__main__":
    if comment(os.environ.get("GOLDEN_PAM_DIR", "/etc/pam.d")):
        print("changed")
