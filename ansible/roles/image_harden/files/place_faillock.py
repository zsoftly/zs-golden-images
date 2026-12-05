#!/usr/bin/env python3
"""Place pam_faillock so a good password succeeds and a failure is counted."""
import pathlib
import re

PREAUTH = "auth requisite pam_faillock.so preauth"
AUTHFAIL = "auth [default=die] pam_faillock.so authfail"
AUTHSUCC = "auth sufficient pam_faillock.so authsucc"
ACCOUNT = "account required pam_faillock.so"


def auth_stack(text):
    lines = [line for line in text.splitlines() if "pam_faillock.so" not in line]
    output = [PREAUTH]
    placed = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("auth") and "pam_unix.so" in stripped:
            line = re.sub(r"success=\d+", "success=1", line)
            output.extend((line, AUTHFAIL, AUTHSUCC))
            placed = True
        else:
            output.append(line)
    if not placed:
        raise SystemExit("common-auth has no pam_unix auth line")
    return "\n".join(output) + "\n"


def account_stack(text):
    lines = [line for line in text.splitlines() if "pam_faillock.so" not in line]
    body = "\n".join(lines)
    if body and not body.endswith("\n"):
        body += "\n"
    return ACCOUNT + "\n" + body


def install(path, updated):
    original = path.read_text() if path.exists() else ""
    if original == updated:
        return False
    path.write_text(updated)
    return True


def main():
    auth = pathlib.Path("/etc/pam.d/common-auth")
    account = pathlib.Path("/etc/pam.d/common-account")
    changed = install(auth, auth_stack(auth.read_text()))
    changed = install(account, account_stack(account.read_text())) or changed
    if changed:
        print("changed")


if __name__ == "__main__":
    main()
