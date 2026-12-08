#!/usr/bin/env python3
"""Validation tests for the golden container image (run by the child pipeline).

Usage: python3 tests/container/test_image.py IMAGE_REF tests.json

Each test prints PASS/FAIL. All results are written to tests.json, which the pipeline later
attaches to the image as a signed "test-results" attestation. Exit code 1 if any test fails.
"""
import datetime as dt
import io
import json
import os
import subprocess
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
EXPECTED_UID = "10001"
REMOVED_PACKAGES = ["shadow-utils", "findutils"]
WRITABLE_OK = ("tmp/", "var/tmp/")


def run(*cmd, check=True):
    """Runs a command and returns its stdout as text."""
    result = subprocess.run(cmd, capture_output=True, text=True)
    if check and result.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {result.stderr.strip()}")
    return result


def export_filesystem(image):
    """Creates a stopped container and returns its whole filesystem as an in-memory tar."""
    cid = run("docker", "create", image).stdout.strip()
    try:
        data = subprocess.run(["docker", "export", cid], capture_output=True, check=True).stdout
    finally:
        run("docker", "rm", cid, check=False)
    return tarfile.open(fileobj=io.BytesIO(data))


def name_of(member):
    """Returns a tar member's path without a leading './' or '/' (docker export varies)."""
    return member.name.lstrip("./") if member.name.startswith("./") else member.name.lstrip("/")


def files(tar):
    """Returns (path, member) for every regular file in the exported filesystem."""
    return [(name_of(m), m) for m in tar.getmembers() if m.isfile()]


def read_file(tar, path):
    """Returns the text of one file from the exported filesystem ('' if missing)."""
    for candidate in (path, "./" + path, "/" + path):
        try:
            return tar.extractfile(candidate).read().decode("utf-8", "replace")
        except (KeyError, AttributeError):
            continue
    return ""


# ---- the tests: each returns (passed: bool, detail: str) ----

def test_runs_as_non_root(image, tar):
    """The default user must be our fixed non-root uid."""
    uid = run("docker", "run", "--rm", image, "id", "-u").stdout.strip()
    return uid == EXPECTED_UID, f"uid={uid}"


def test_no_setuid_files(image, tar):
    """No file may carry setuid/setgid bits (they allow privilege escalation)."""
    bad = [name for name, m in files(tar) if m.mode & 0o6000]
    return not bad, ", ".join(bad[:10]) or "none"


def test_no_world_writable_files(image, tar):
    """Outside temp folders nobody but the owner may write to files."""
    bad = [name for name, m in files(tar) if m.mode & 0o002 and not name.startswith(WRITABLE_OK)]
    return not bad, ", ".join(bad[:10]) or "none"


def test_build_helpers_removed(image, tar):
    """Packages used only during the build must be gone."""
    out = run("docker", "run", "--rm", image, "rpm", "-q", *REMOVED_PACKAGES, check=False).stdout
    still_there = [p for p in REMOVED_PACKAGES if f"package {p} is not installed" not in out]
    return not still_there, "installed: " + (", ".join(still_there) or "none")


def test_package_caches_cleared(image, tar):
    """Package-manager caches only make the image bigger and leak metadata."""
    cached = [name for name, _ in files(tar) if name.startswith(("var/cache/dnf/", "var/cache/yum/"))]
    return not cached, f"{len(cached)} cached file(s)"


def test_app_user_has_no_login_shell(image, tar):
    """The app user exists with uid 10001 and cannot log in interactively."""
    for line in read_file(tar, "etc/passwd").splitlines():
        parts = line.split(":")
        if parts[0] == "app":
            return parts[2] == EXPECTED_UID and parts[6].endswith("nologin"), line
    return False, "user 'app' not found"


def test_is_rhel9(image, tar):
    """The base must be the approved RHEL 9 family."""
    os_release = read_file(tar, "etc/os-release")
    ok = 'ID="rhel"' in os_release and 'VERSION_ID="9' in os_release
    return ok, next((l for l in os_release.splitlines() if l.startswith("PRETTY_NAME")), "no os-release")


def test_traceability_labels(image, tar):
    """Labels must point back to the commit and the pinned base."""
    labels = json.loads(run("docker", "inspect", "--format", "{{json .Config.Labels}}", image).stdout) or {}
    needed = ["org.opencontainers.image.revision", "org.opencontainers.image.base.digest",
              "org.opencontainers.image.version"]
    missing = [k for k in needed if labels.get(k, "unknown") in ("", "unknown")]
    return not missing, "missing: " + (", ".join(missing) or "none")


def test_consumer_image_builds(image, tar):
    """A team's image built FROM the golden base must build, run, and stay non-root."""
    tag = "golden-consumer-test:local"
    build = run("docker", "build", "--quiet", "--build-arg", f"GOLDEN_IMAGE={image}",
                "-t", tag, os.path.join(HERE, "consumer"), check=False)
    if build.returncode != 0:
        return False, build.stderr.strip()[-300:]
    out = run("docker", "run", "--rm", tag, check=False).stdout.strip()
    return out == f"hello from golden base as uid {EXPECTED_UID}", out


TESTS = [
    test_runs_as_non_root,
    test_no_setuid_files,
    test_no_world_writable_files,
    test_build_helpers_removed,
    test_package_caches_cleared,
    test_app_user_has_no_login_shell,
    test_is_rhel9,
    test_traceability_labels,
    test_consumer_image_builds,
]


def main():
    """Runs every test, prints results, writes the JSON report, and sets the exit code."""
    image, report_path = sys.argv[1], sys.argv[2]
    tar = export_filesystem(image)
    results = []
    for test in TESTS:
        try:
            passed, detail = test(image, tar)
        except Exception as exc:  # a crashing test counts as a failure
            passed, detail = False, f"error: {exc}"
        name = test.__name__.removeprefix("test_")
        print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
        results.append({"name": name, "description": test.__doc__, "passed": bool(passed), "detail": detail})
    report = {
        "suite": "golden-container-validation",
        "image": image,
        "passed": all(r["passed"] for r in results),
        "total": len(results),
        "failed": sum(not r["passed"] for r in results),
        "finishedOn": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "results": results,
    }
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(f"\n{report['total'] - report['failed']}/{report['total']} tests passed")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
