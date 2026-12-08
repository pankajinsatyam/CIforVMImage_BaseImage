"""Custom Checkov checks for golden-image Dockerfiles.

Checkov's built-in rules already cover: a USER exists (CKV_DOCKER_3), the last USER is not root
(CKV_DOCKER_8), no ADD (CKV_DOCKER_4), "update" is not used alone (CKV_DOCKER_5),
and no sudo (CKV2_DOCKER_1).
These custom checks add the factory rules that Checkov does not have built in.
Checkov loads this file through --external-checks-dir (see .checkov.yaml).
"""
from __future__ import annotations

import re

from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.dockerfile.base_dockerfile_check import BaseDockerfileCheck

# The digest-pinned base the pipeline passes in from base/container-base.lock.
PIPELINE_BASE_ARGS = {"${BASE_IMAGE}", "$BASE_IMAGE"}
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
STAGE_ALIAS = re.compile(r"\s+as\s+(\S+)$", re.IGNORECASE)
PIPE_TO_SHELL = re.compile(r"(curl|wget)[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b")


def from_image(value: str) -> tuple[str, str | None]:
    """Splits a FROM value into (image, stage alias), dropping a --platform flag if present."""
    value = re.sub(r"^--platform=\S+\s+", "", value.strip())
    match = STAGE_ALIAS.search(value)
    if match:
        return value[: match.start()].strip(), match.group(1)
    return value, None


class BaseImagePinnedByDigest(BaseDockerfileCheck):
    """Every FROM must be the pipeline's pinned base, an earlier build stage, or image@sha256:..."""

    def __init__(self) -> None:
        """Registers the check with Checkov for FROM instructions."""
        super().__init__(
            name="Ensure the base image is pinned by digest (image@sha256:...)",
            id="CKV_GOLDEN_1",
            categories=(CheckCategories.SUPPLY_CHAIN,),
            supported_instructions=("FROM",),
        )

    def scan_resource_conf(self, conf):
        """Fails on the first FROM that uses a moving tag instead of a digest."""
        stages: set[str] = set()
        for instruction in conf:
            image, alias = from_image(instruction["value"])
            pinned = (
                image in PIPELINE_BASE_ARGS
                or image in stages          # FROM an earlier stage in the same file
                or image == "scratch"       # empty image, nothing to pin
                or bool(DIGEST.search(image))
            )
            if not pinned:
                return CheckResult.FAILED, [instruction]
            if alias:
                stages.add(alias)
        return CheckResult.PASSED, conf


class NoPipeToShell(BaseDockerfileCheck):
    """RUN must not download a script and pipe it straight into a shell (unverified code)."""

    def __init__(self) -> None:
        """Registers the check with Checkov for RUN instructions."""
        super().__init__(
            name="Ensure RUN does not pipe a download into a shell (curl | sh)",
            id="CKV_GOLDEN_2",
            categories=(CheckCategories.SUPPLY_CHAIN,),
            supported_instructions=("RUN",),
        )

    def scan_resource_conf(self, conf):
        """Fails on the first RUN that contains curl/wget ... | sh."""
        for instruction in conf:
            if PIPE_TO_SHELL.search(instruction["value"]):
                return CheckResult.FAILED, [instruction]
        return CheckResult.PASSED, conf


# Creating the objects registers them with Checkov.
check_pinned = BaseImagePinnedByDigest()
check_pipe = NoPipeToShell()
