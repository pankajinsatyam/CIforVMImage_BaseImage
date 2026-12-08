#!/usr/bin/env python3
"""Vulnerability exceptions: validate them and turn the active ones into a Trivy ignore file.

Usage:
  python3 scripts/exceptions.py validate security/exceptions.yaml
  python3 scripts/exceptions.py trivyignore security/exceptions.yaml OUT_FILE --scope container|vm

Every exception must have an owner and an expiry date. Expired ones are left out of the
ignore file, so the scan gate blocks the build again until someone fixes or renews it.
"""
import argparse
import datetime as dt
import sys

import yaml

REQUIRED = ("id", "owner", "reason", "approved", "expires")
MAX_DAYS = 90
VALID_SCOPES = {"container", "vm"}


def load(path):
    """Reads the YAML file and returns the list under 'exceptions' (empty list if none)."""
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    items = data.get("exceptions") or []
    if not isinstance(items, list):
        raise SystemExit(f"{path}: 'exceptions' must be a list")
    return items


def to_date(value, field, entry_id):
    """Turns a YAML value into a date, or explains which field is wrong."""
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(str(value))
    except ValueError:
        raise ValueError(f"{entry_id}: '{field}' must be a date like 2026-12-31, got {value!r}")


def check_entry(entry, today):
    """Checks one exception. Returns (errors, is_active)."""
    errors = []
    entry_id = entry.get("id", "<missing id>")
    for field in REQUIRED:
        if not str(entry.get(field, "")).strip():
            errors.append(f"{entry_id}: missing '{field}'")
    if errors:
        return errors, False
    try:
        approved = to_date(entry["approved"], "approved", entry_id)
        expires = to_date(entry["expires"], "expires", entry_id)
    except ValueError as exc:
        return [str(exc)], False
    if expires < approved:
        errors.append(f"{entry_id}: expires is before approved")
    if (expires - approved).days > MAX_DAYS:
        errors.append(f"{entry_id}: exception lasts {(expires - approved).days} days; max is {MAX_DAYS}")
    scopes = set(entry.get("scope") or VALID_SCOPES)
    if not scopes <= VALID_SCOPES:
        errors.append(f"{entry_id}: scope must be from {sorted(VALID_SCOPES)}")
    return errors, expires >= today


def validate(path, today):
    """Validates every entry. Returns (errors, active_entries, expired_entries)."""
    errors, active, expired = [], [], []
    for entry in load(path):
        entry_errors, is_active = check_entry(entry, today)
        errors.extend(entry_errors)
        if not entry_errors:
            (active if is_active else expired).append(entry)
    return errors, active, expired


def cmd_validate(args):
    """CLI 'validate': prints problems and fails if any entry is badly formed."""
    errors, active, expired = validate(args.file, args.today)
    for entry in expired:
        print(f"WARNING: exception {entry['id']} (owner {entry['owner']}) expired on {entry['expires']}; it is no longer applied")
    for err in errors:
        print(f"ERROR: {err}")
    print(f"{len(active)} active, {len(expired)} expired, {len(errors)} errors")
    return 1 if errors else 0


def cmd_trivyignore(args):
    """CLI 'trivyignore': writes the active exceptions for one scope as a .trivyignore file."""
    errors, active, _ = validate(args.file, args.today)
    if errors:
        for err in errors:
            print(f"ERROR: {err}")
        return 1
    lines = ["# Generated from security/exceptions.yaml - do not edit"]
    for entry in active:
        if args.scope in set(entry.get("scope") or VALID_SCOPES):
            lines.append(f"# owner={entry['owner']} expires={entry['expires']} reason={entry['reason']}")
            lines.append(str(entry["id"]))
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"wrote {args.out} with {sum(1 for l in lines if not l.startswith('#'))} active exception(s) for scope '{args.scope}'")
    return 0


def main():
    """Parses the command line and runs the chosen sub-command."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--today", type=dt.date.fromisoformat, default=dt.date.today(), help="override today's date (for tests)")
    sub = parser.add_subparsers(dest="command", required=True)
    p_val = sub.add_parser("validate")
    p_val.add_argument("file")
    p_ign = sub.add_parser("trivyignore")
    p_ign.add_argument("file")
    p_ign.add_argument("out")
    p_ign.add_argument("--scope", choices=sorted(VALID_SCOPES), required=True)
    args = parser.parse_args()
    return cmd_validate(args) if args.command == "validate" else cmd_trivyignore(args)


if __name__ == "__main__":
    sys.exit(main())
