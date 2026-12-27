"""Statically check a useful subset of OpenSSH client configuration."""
from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path

VALUE_CHOICES = {
    "identitiesonly": {"yes", "no"},
    "forwardagent": {"yes", "no"},
    "forwardx11": {"yes", "no"},
    "compression": {"yes", "no"},
    "requesttty": {"no", "yes", "force", "auto"},
}
ONE_VALUE = {"hostname", "user", "port", "identityfile", "proxyjump", "proxycommand", "serveraliveinterval", "serveralivecountmax", "connecttimeout", "canonicalizehostname"}


def audit(text: str) -> list[str]:
    findings: list[str] = []
    aliases: set[str] = set()
    for line_no, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            fields = shlex.split(raw, comments=True, posix=True)
        except ValueError as exc:
            findings.append(f"line {line_no}: invalid quoting: {exc}")
            continue
        if not fields:
            continue
        key = fields[0].lower()
        values = fields[1:]
        if key == "host":
            if not values:
                findings.append(f"line {line_no}: Host requires at least one pattern")
            for alias in values:
                normalized = alias.casefold()
                if normalized in aliases:
                    findings.append(f"line {line_no}: duplicate Host pattern: {alias}")
                aliases.add(normalized)
        elif key == "match":
            if not values:
                findings.append(f"line {line_no}: Match requires criteria")
        elif key in VALUE_CHOICES:
            if len(values) != 1 or values[0].lower() not in VALUE_CHOICES[key]:
                findings.append(f"line {line_no}: {fields[0]} requires one valid value")
        elif key in ONE_VALUE:
            if len(values) != 1:
                findings.append(f"line {line_no}: {fields[0]} requires exactly one value")
            elif key == "port" and (not values[0].isdigit() or not 1 <= int(values[0]) <= 65535):
                findings.append(f"line {line_no}: Port must be an integer from 1 to 65535")
            elif key in {"serveraliveinterval", "serveralivecountmax", "connecttimeout"} and (not values[0].isdigit()):
                findings.append(f"line {line_no}: {fields[0]} must be a non-negative integer")
        elif key in {"include", "sendenv", "setenv", "canonicaldomains", "userknownhostsfile", "globalknownhostsfile"}:
            if not values:
                findings.append(f"line {line_no}: {fields[0]} requires at least one value")
        else:
            findings.append(f"line {line_no}: unsupported or unknown directive: {fields[0]}")
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit selected ssh_config syntax without connecting to any host.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        text = args.file.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        print(f"ERROR: cannot read config: {exc}", file=sys.stderr)
        return 2
    findings = audit(text)
    if args.json:
        print(json.dumps({"file": str(args.file), "findings": findings, "valid": not findings}, ensure_ascii=False, indent=2))
    elif findings:
        for finding in findings:
            print(f"ERROR: {finding}")
    else:
        print("OK: supported ssh_config directives look valid")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
