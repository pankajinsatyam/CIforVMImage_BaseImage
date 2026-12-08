#!/usr/bin/env python3
"""Image lifecycle report and retirement for golden images in GitHub Container Registry.

Tracks three numbers for each golden image:
  - image age:  how old the image running in prod is
  - patch lag:  how many days a newer (patched) build has been waiting while prod still runs
                an older one. 0 means prod is on the newest build.
  - adoption:   how many files in your repos build FROM / use the golden image
                (needs an ADOPTION_TOKEN with code-search access; otherwise "n/a")

Retirement policy:
  - versions older than WARN_DAYS are marked "deprecated" in the report
  - versions older than RETIRE_DAYS are deleted, unless they carry 'prod' or 'dev', or are one
    of the newest KEEP_PROD prod-* releases (kept for rollback)
  - a retired image's signature/attestation entries (sha256-<digest>.sig/.att) go with it
Deletion only happens with --apply; the default is a dry run.

Usage:
  python3 scripts/lifecycle.py --owner OWNER --package golden-ubi9-minimal [--apply] [--report out.md]
  python3 scripts/lifecycle.py --fixture tests/lifecycle/versions.json --package demo   (offline test)
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"
SUPPLY_CHAIN_TAG = re.compile(r"^(sha256-[0-9a-f]{64})\.(sig|att|sbom)$")
PROTECTED_TAGS = {"prod", "dev"}


def api(method, path, token):
    """Calls the GitHub REST API and returns parsed JSON (None for empty responses)."""
    req = urllib.request.Request(f"{API}{path}", method=method)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req) as resp:
        body = resp.read()
    return json.loads(body) if body else None


def owner_path(owner, token):
    """Returns '/users/OWNER' or '/orgs/OWNER' depending on what kind of account it is."""
    info = api("GET", f"/users/{owner}", token)
    return f"/orgs/{owner}" if info.get("type") == "Organization" else f"/users/{owner}"


def list_versions(owner, package, token):
    """Fetches every version of a container package (all pages)."""
    base = owner_path(owner, token)
    versions, page = [], 1
    while True:
        batch = api("GET", f"{base}/packages/container/{package}/versions?per_page=100&page={page}", token)
        if not batch:
            return versions, base
        versions.extend(batch)
        page += 1


def tags_of(version):
    """Returns the tags on a package version."""
    return version.get("metadata", {}).get("container", {}).get("tags", []) or []


def age_days(version, now):
    """Days since the version was created."""
    created = dt.datetime.fromisoformat(version["created_at"].replace("Z", "+00:00"))
    return (now - created).days


def classify(versions, now, warn_days, retire_days, keep_prod):
    """Splits versions into images and supply-chain records, and decides each image's status.

    Returns (images, records) where each image dict gets 'status' and 'age' keys.
    """
    images, records = [], []
    for v in versions:
        tags = tags_of(v)
        if tags and all(SUPPLY_CHAIN_TAG.match(t) for t in tags):
            records.append(v)
        else:
            images.append(v)
    images.sort(key=lambda v: v["created_at"], reverse=True)
    prod_releases = [v for v in images if any(t.startswith("prod-") for t in tags_of(v))]
    rollback_ids = {v["id"] for v in prod_releases[:keep_prod]}
    for v in images:
        tags, v["age"] = set(tags_of(v)), age_days(v, now)
        if "prod" in tags:
            v["status"] = "prod"
        elif "dev" in tags:
            v["status"] = "current dev"
        elif v["id"] in rollback_ids:
            v["status"] = "rollback (kept)"
        elif v["age"] > retire_days:
            v["status"] = "retire"
        elif v["age"] > warn_days:
            v["status"] = "deprecated"
        else:
            v["status"] = "active"
    return images, records


def records_for(digest, records):
    """Finds the .sig/.att entries that belong to one image digest."""
    prefix = digest.replace(":", "-")
    return [r for r in records if any(t.startswith(prefix + ".") for t in tags_of(r))]


def metrics(images):
    """Works out image age and patch lag for the prod image."""
    prod = next((v for v in images if v["status"] == "prod"), None)
    newest = images[0] if images else None
    if not prod:
        return {"prod_age_days": None, "patch_lag_days": None, "newest_age_days": newest["age"] if newest else None}
    # Builds made after the prod image are newer (patched) images prod has not picked up yet.
    # Patch lag = how long the oldest of those has been waiting.
    newer = [v for v in images if v["created_at"] > prod["created_at"]]
    lag = max(v["age"] for v in newer) if newer else 0
    return {"prod_age_days": prod["age"], "patch_lag_days": lag, "newest_age_days": newest["age"]}


def adoption(owner, package, token):
    """Counts files in the owner's repos that mention the golden image (code search)."""
    if not token:
        return None
    query = urllib.parse.quote(f'"{package}" user:{owner}')
    try:
        return api("GET", f"/search/code?q={query}&per_page=1", token).get("total_count")
    except urllib.error.HTTPError:
        return None


def render(package, images, m, adopted, deleted, dry_run):
    """Builds the markdown report."""
    lines = [f"## Lifecycle: `{package}`", ""]
    lines += [
        "| Metric | Value |", "|---|---|",
        f"| Prod image age | {fmt_days(m['prod_age_days'])} |",
        f"| Patch lag (newer build waiting for prod) | {fmt_days(m['patch_lag_days'])} |",
        f"| Newest build age | {fmt_days(m['newest_age_days'])} |",
        f"| Adoption (files using it) | {adopted if adopted is not None else 'n/a (set ADOPTION_TOKEN)'} |",
        "",
        "| Tags | Digest | Age | Status |", "|---|---|---|---|",
    ]
    for v in images:
        tags = ", ".join(t for t in tags_of(v)) or "(untagged)"
        lines.append(f"| {tags} | `{v['name'][:19]}` | {v['age']}d | {v['status']} |")
    if deleted:
        verb = "Would delete" if dry_run else "Deleted"
        lines += ["", f"**{verb} {len(deleted)} package version(s)** (images plus their signatures/attestations)."]
    return "\n".join(lines) + "\n"


def fmt_days(value):
    """Formats a day count, or 'n/a' when unknown."""
    return "n/a" if value is None else f"{value} day(s)"


def main():
    """Loads versions, classifies them, optionally deletes retired ones, and writes the report."""
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--owner", default=os.environ.get("GITHUB_REPOSITORY_OWNER", ""))
    p.add_argument("--package", required=True)
    p.add_argument("--warn-days", type=int, default=int(os.environ.get("WARN_DAYS", 60)))
    p.add_argument("--retire-days", type=int, default=int(os.environ.get("RETIRE_DAYS", 90)))
    p.add_argument("--keep-prod", type=int, default=int(os.environ.get("KEEP_PROD", 3)))
    p.add_argument("--apply", action="store_true", help="really delete (default is dry run)")
    p.add_argument("--report", help="append the markdown report to this file")
    p.add_argument("--fixture", help="read versions from a JSON file instead of the API (testing)")
    p.add_argument("--now", help="override current time, ISO format (testing)")
    a = p.parse_args()

    token = os.environ.get("GITHUB_TOKEN", "")
    now = dt.datetime.fromisoformat(a.now) if a.now else dt.datetime.now(dt.timezone.utc)
    if a.fixture:
        with open(a.fixture, encoding="utf-8") as fh:
            versions, base = json.load(fh), None
    else:
        try:
            versions, base = list_versions(a.owner, a.package, token)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                print(f"package {a.package} not found yet - nothing to report")
                return 0
            raise

    images, records = classify(versions, now, a.warn_days, a.retire_days, a.keep_prod)
    to_delete = []
    for v in (i for i in images if i["status"] == "retire"):
        to_delete.append(v)
        to_delete.extend(records_for(v["name"], records))
    for v in to_delete:
        label = ", ".join(tags_of(v)) or v["name"][:19]
        if a.apply and base:
            api("DELETE", f"{base}/packages/container/{a.package}/versions/{v['id']}", token)
            print(f"deleted {label}")
        else:
            print(f"[dry run] would delete {label}")

    report = render(a.package, images, metrics(images), adoption(a.owner, a.package, os.environ.get("ADOPTION_TOKEN", "")),
                    to_delete, dry_run=not (a.apply and base))
    print(report)
    if a.report:
        with open(a.report, "a", encoding="utf-8") as fh:
            fh.write(report + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
