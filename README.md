# Golden Image Factory

One factory, two build paths — **containers** and **VMs** — sharing the same controls.
Everything runs on GitHub Actions; nothing needs to be installed on your machine.

![Golden Image Factory architecture: container and VM paths through 8 stages, with shared controls for SBOM, scanning, tests and signing](docs/architecture.png)

| Path | Base | Build tool | Output | Published to |
|---|---|---|---|---|
| Container | Red Hat UBI 9 minimal, pinned by digest | Docker Buildx | `golden-ubi9-minimal` image | `ghcr.io/<owner>/golden-ubi9-minimal` |
| VM | Amazon Linux 2023 AMI, pinned by AMI ID | Packer | `golden-al2023-<version>` AMI | AMI in your AWS account + signed record at `ghcr.io/<owner>/golden-al2023-ami` |

GitHub Container Registry (GHCR) plays the role of Artifactory here: `dev` and `prod` tags
are the two "repositories", and promotion moves a tag, never rebuilds.

---

## The eight stages, and where each one lives

| # | Stage (in plain words) | Container path | VM path |
|---|---|---|---|
| 1 | **Golden base** — start from an approved, pinned base; refresh it on a schedule and when a fix lands | `base/container-base.lock`, `scripts/pin-container-base.sh` | `base/vm-base.lock`, `scripts/pin-vm-base.sh` |
| 2 | **Build from Git** — hardened (CIS), unneeded packages removed, runs as non-root | `containers/golden-base/Dockerfile` | `vm/golden-al2023.pkr.hcl`, `vm/scripts/harden.sh` |
| 3 | **SBOM + provenance** — what is inside; who built it, from which commit, on which runner | Syft in `container-factory.yml`, `scripts/make_provenance.py` | Syft in `vm/scripts/sbom-and-scan.sh`, same provenance script |
| 4 | **Scanning gates** — fail on CRITICAL CVEs, policy checks, secret detection; exceptions need owner + expiry | Trivy, Dockle (CIS), Checkov (`.checkov.yaml`, `policies/checkov/`), gitleaks, `security/exceptions.yaml` | Trivy inside the VM, same exceptions file |
| 5 | **Validation tests** in a child pipeline | `validate-container.yml` (child) + `tests/container/` | `vm/tests/validate.sh` (runs inside the build VM) |
| 6 | **Signing** — Cosign; SBOM, provenance, scan and test results attached as signed attestations | `scripts/sign-and-attest.sh` | same script, on the VM image record |
| 7 | **Publish + promote** dev → prod only if checks pass | `container-factory.yml` → `promote.yml` | `vm-factory.yml` → `promote.yml` |
| 8 | **Consumers protected; lifecycle tracked** | Kyverno policy `deploy/kyverno/`, demo in `admission-demo.yml` | `scripts/verify-vm-image.sh` before launching an AMI |
|   | Image age, patch lag, adoption, retirement | `lifecycle.yml`, `scripts/lifecycle.py` | `scripts/retire-amis.sh` |

## How a build flows

```
push / schedule
   │
   ▼
[1 pin base] ──► [2 build + SBOM] ──┬──► [3 scan gates] ──┐
                                    └──► [4 tests (child)] ┴──► [5 push to dev, sign, attest]
                                                                         │
                                         manual "Promote" (verify again) ▼
                                                               [prod tag on same digest]
                                                                         │
                                       Kyverno / verify-vm-image.sh ─────┘  only signed images run
```

## Workflows

| Workflow | When it runs | What it does |
|---|---|---|
| **Container factory** | Push to container files, manual, or from the schedule | Stages 1–6 for the container image, publishes to `dev` |
| **VM factory** | Push to VM files, manual, or from the schedule | Same for the AMI. Skips itself if AWS is not set up |
| **Scheduled rebuild** | Daily | Rebuilds when the base changed, a fixable HIGH/CRITICAL CVE appeared, or it is Monday |
| **Promote** | Manual | Verifies signature + all attestations, re-scans, then tags the same digest `prod` |
| **Admission demo** | Manual | Spins up a throw-away kind cluster with Kyverno; signed image allowed, unsigned denied |
| **Lifecycle** | Mondays (dry run), or manual with *apply* | Report of image age, patch lag, adoption; retires versions older than 90 days |

---

## Setup

### Container path — works right away
1. Push this repo. **Container factory** starts on its own.
2. The first run pins the base digest and commits it to `base/container-base.lock`.
3. When it is green, open **Actions → Promote → Run workflow** (kind: container) to move it to prod.
4. Optional: **Settings → Environments → prod → Required reviewers** to add a human approval step.

### VM path — needs AWS
1. Create an IAM role GitHub can assume with OIDC (preferred — no stored keys), using the permissions in
   `vm/iam-policy.json`. Save its ARN as repo secret **`AWS_ROLE_ARN`**.
   *Or* save **`AWS_ACCESS_KEY_ID`** and **`AWS_SECRET_ACCESS_KEY`** as secrets.
2. Optional repo variable **`AWS_REGION`** (default `ap-south-1`). The region needs a default VPC.
3. Run **VM factory** manually. Cost: a `t3.micro` for ~10–15 minutes per build, plus ~8 GB of
   snapshot storage per AMI kept (the lifecycle workflow retires old ones).

### Signing keys
By default signing is **keyless**: each run gets a short-lived certificate tied to *this repo's
workflow on main*, so there is no private key to leak. To use a key held in a vault or KMS instead:
- repo variable **`COSIGN_KEY_REF`**, e.g. `awskms://alias/golden-signing` or `hashivault://golden-signing`
- repo variable **`COSIGN_PUBLIC_KEY_REF`** (for verification), e.g. the same KMS URI or `cosign.pub`
- switch the Kyverno policy to the `keys:` attestor (commented in the file)

The signing step needs access to that KMS/vault (for AWS KMS, add `kms:Sign` and `kms:GetPublicKey` to the role).

### Adoption numbers (optional)
Add a secret **`ADOPTION_TOKEN`** (a fine-grained token with read access to your repos). Lifecycle
then counts how many files in your repos use each golden image.

---

## Using the golden images

**Containers** — build on the golden base by digest:
```dockerfile
FROM ghcr.io/<owner>/golden-ubi9-minimal@sha256:<digest-of-prod>
```
In Kubernetes, label a namespace `golden-images=enforced` and apply
`deploy/kyverno/verify-golden-images.yaml` (replace `OWNER/REPO` with this repo and `OWNER` with your lowercase user). Unsigned or foreign images are rejected.

**VMs** — never launch an AMI by a hand-copied ID. Ask the verifier:
```bash
FACTORY_REPO=<owner>/<this-repo> scripts/verify-vm-image.sh prod
# AMI_ID=ami-0abc...   (only printed if signature + SBOM + provenance + scan + tests all verify)
```
Feed that AMI ID to Terraform / your launch template. AWS's **Allowed AMIs** account setting can
add a second guard so only AMIs owned by your account can be launched.

## Policy checks (Checkov)
Checkov runs before every build, on two things:
- **Dockerfiles**: Checkov's built-in rules (a USER exists, the last USER is not root, no ADD,
  no sudo, and more) plus two of our own in `policies/checkov/`: the base must be pinned by
  digest, and no `curl | sh` downloads.
- **GitHub Actions workflows**: Checkov's built-in rules for workflows (for example, no
  overly broad permissions and no script injection from untrusted input).

Skipped rules, each with its reason, are listed in `.checkov.yaml`. Packer templates are not a
Checkov framework, so the VM path relies on the in-VM tests for its hardening checks.

## Exceptions
Add an entry to `security/exceptions.yaml` with `id`, `owner`, `reason`, `approved`, `expires`
(max 90 days). Missing fields fail the pipeline. Expired entries stop being applied, so the scan
gate blocks again until the issue is fixed or the exception is renewed.

## Honest limits of this practice version
- **VM tests** run inside the Packer build instance (before the AMI is created), not in a separate
  child workflow — launching a second instance just to test would need extra IAM setup and cost.
- **GHCR stands in for Artifactory.** For Artifactory, swap the login and registry name; `crane`,
  `cosign` and `oras` work the same way against it.
- Third-party actions are pinned to major versions for readability. In production, pin every
  action to a full commit SHA, because a hijacked tag on a popular action can run attacker code in your pipeline.
- Large SBOMs can hit size limits on the public Sigstore transparency log in keyless mode. If that
  happens, use key mode with a private log or `--tlog-upload=false`.
