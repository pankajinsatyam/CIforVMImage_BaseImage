#!/usr/bin/env python3
"""Writes a SLSA v1 provenance predicate for one build: who built it, from which commit,
on which runner, and from which base image.

Cosign wraps this predicate into a signed in-toto statement with:
  cosign attest --type slsaprovenance1 --predicate provenance.json IMAGE@DIGEST

Usage:
  python3 scripts/make_provenance.py --kind container --base-uri REPO --base-digest sha256:... --out provenance.json
"""
import argparse
import datetime as dt
import json
import os


def env(name, default="unknown"):
    """Returns a GitHub Actions environment variable, or a default when running locally."""
    return os.environ.get(name, default)


def split_digest(digest):
    """Turns 'sha256:abc' into {'sha256': 'abc'}; leaves other strings (like AMI IDs) as 'id'."""
    if ":" in digest:
        algo, value = digest.split(":", 1)
        return {algo: value}
    return {"id": digest}


def build_predicate(kind, base_uri, base_digest, started_on):
    """Builds the SLSA v1 provenance predicate as a Python dict."""
    server = env("GITHUB_SERVER_URL", "https://github.com")
    repo = env("GITHUB_REPOSITORY")
    run_url = f"{server}/{repo}/actions/runs/{env('GITHUB_RUN_ID')}/attempts/{env('GITHUB_RUN_ATTEMPT', '1')}"
    workflow_ref = env("GITHUB_WORKFLOW_REF")  # owner/repo/.github/workflows/x.yml@refs/heads/main
    return {
        "buildDefinition": {
            "buildType": f"{server}/{repo}/build-types/{kind}@v1",
            "externalParameters": {
                "workflow": {
                    "repository": f"{server}/{repo}",
                    "ref": env("GITHUB_REF"),
                    "path": workflow_ref.split("@")[0].split("/", 2)[-1] if "@" in workflow_ref else workflow_ref,
                },
                "event": env("GITHUB_EVENT_NAME"),
            },
            "internalParameters": {
                "github": {
                    "actor": env("GITHUB_ACTOR"),
                    "triggering_actor": env("GITHUB_TRIGGERING_ACTOR", env("GITHUB_ACTOR")),
                    "run_number": env("GITHUB_RUN_NUMBER"),
                }
            },
            "resolvedDependencies": [
                {
                    "uri": f"git+{server}/{repo}@{env('GITHUB_REF')}",
                    "digest": {"gitCommit": env("FACTORY_COMMIT", env("GITHUB_SHA"))},
                },
                {"uri": base_uri, "digest": split_digest(base_digest)},
            ],
        },
        "runDetails": {
            "builder": {"id": f"{server}/{workflow_ref}"},
            "metadata": {
                "invocationId": run_url,
                "startedOn": started_on,
                "finishedOn": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            "byproducts": [
                {
                    "name": "runner",
                    "annotations": {
                        "runner_name": env("RUNNER_NAME"),
                        "runner_os": env("RUNNER_OS"),
                        "runner_arch": env("RUNNER_ARCH"),
                        "runner_image": env("ImageOS"),
                        "runner_image_version": env("ImageVersion"),
                        "runner_environment": env("RUNNER_ENVIRONMENT", "github-hosted"),
                    },
                }
            ],
        },
    }


def main():
    """Reads the command-line options and writes the predicate file."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--kind", choices=["container", "vm"], required=True)
    parser.add_argument("--base-uri", required=True, help="where the base came from, e.g. the base image repo or SSM parameter")
    parser.add_argument("--base-digest", required=True, help="sha256:... for containers, ami-... for VMs")
    parser.add_argument("--started-on", default=env("FACTORY_STARTED_ON", dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")))
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    predicate = build_predicate(args.kind, args.base_uri, args.base_digest, args.started_on)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(predicate, fh, indent=2)
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
