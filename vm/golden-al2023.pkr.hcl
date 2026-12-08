# Packer template for the golden VM image (Amazon Linux 2023 AMI).
# Same controls as the container path: pinned base, CIS-style hardening, non-root app user,
# in-VM validation tests, SBOM + vulnerability gate. If any step fails, no AMI is created.

packer {
  required_plugins {
    amazon = {
      source  = "github.com/hashicorp/amazon"
      version = "~> 1.3"
    }
  }
}

variable "region" {
  type        = string
  description = "AWS region to build in (the AMI is created here)."
}

variable "source_ami" {
  type        = string
  description = "Pinned base AMI ID from base/vm-base.lock."
  validation {
    condition     = can(regex("^ami-[0-9a-f]{8,17}$", var.source_ami))
    error_message = "The source_ami must be a pinned AMI ID like ami-0123456789abcdef0."
  }
}

variable "version" {
  type        = string
  description = "Factory version string, e.g. 20261209.0930-abc1234."
}

variable "git_commit" {
  type    = string
  default = "unknown"
}

variable "build_run_url" {
  type    = string
  default = "local"
}

variable "instance_type" {
  type    = string
  default = "t3.micro"
}

variable "trivyignore_path" {
  type        = string
  description = "Active vulnerability exceptions for the VM path (generated from security/exceptions.yaml)."
}

variable "syft_version" {
  type    = string
  default = "v1.18.1"
}

variable "trivy_version" {
  type    = string
  default = "v0.58.1"
}

locals {
  ami_name = "golden-al2023-${var.version}"
  common_tags = {
    ManagedBy = "golden-image-factory"
    Factory   = "golden-image-factory"
    Version   = var.version
    GitCommit = var.git_commit
    SourceAMI = var.source_ami
    BuildRun  = var.build_run_url
  }
}

source "amazon-ebs" "al2023" {
  region                      = var.region
  source_ami                  = var.source_ami
  instance_type               = var.instance_type
  ssh_username                = "ec2-user"
  associate_public_ip_address = true

  # Only the runner's own public IP may SSH to the temporary build instance.
  temporary_security_group_source_public_ip = true

  ami_name        = local.ami_name
  ami_description = "Golden AL2023 image ${var.version} built by golden-image-factory from ${var.git_commit}"
  encrypt_boot    = true
  imds_support    = "v2.0"

  # Require IMDSv2 on the build instance too.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  launch_block_device_mappings {
    device_name           = "/dev/xvda"
    volume_size           = 8
    volume_type           = "gp3"
    encrypted             = true
    delete_on_termination = true
  }

  run_tags      = merge(local.common_tags, { Name = "packer-build-${local.ami_name}" })
  tags          = merge(local.common_tags, { Name = local.ami_name, Stage = "dev" })
  snapshot_tags = merge(local.common_tags, { Name = local.ami_name })
}

build {
  name    = "golden-al2023"
  sources = ["source.amazon-ebs.al2023"]

  # 1. Workspace inside the VM for our scripts, tools and reports.
  provisioner "shell" {
    inline = ["mkdir -p /tmp/factory/out /tmp/factory/bin && chmod 0755 /tmp/factory /tmp/factory/out"]
  }

  # 2. Upload hardening scripts, tests, and the active vulnerability exceptions.
  provisioner "file" {
    source      = "${path.root}/scripts"
    destination = "/tmp/factory"
  }

  provisioner "file" {
    source      = "${path.root}/tests"
    destination = "/tmp/factory"
  }

  provisioner "file" {
    source      = var.trivyignore_path
    destination = "/tmp/factory/.trivyignore"
  }

  # 3. Harden: patches, remove unneeded packages, CIS-style settings, non-root app user.
  provisioner "shell" {
    inline = ["sudo bash /tmp/factory/scripts/harden.sh"]
  }

  # 4. Validation tests inside the VM; any failure stops the build (no AMI).
  provisioner "shell" {
    inline = ["sudo bash /tmp/factory/tests/validate.sh /tmp/factory/out/tests.json"]
  }

  # 5. SBOM (Syft) + vulnerability gate (Trivy). Critical findings stop the build (no AMI).
  provisioner "shell" {
    environment_vars = [
      "SYFT_VERSION=${var.syft_version}",
      "TRIVY_VERSION=${var.trivy_version}",
    ]
    inline = ["sudo -E bash /tmp/factory/scripts/sbom-and-scan.sh"]
  }

  # 6. Bring the evidence (SBOM, scan reports, test results) back to the runner.
  provisioner "file" {
    direction   = "download"
    source      = "/tmp/factory/out/"
    destination = "${path.root}/out/"
  }

  # 7. Remove build tools, keys and logs so they are not baked into the image.
  provisioner "shell" {
    inline = ["sudo bash /tmp/factory/scripts/cleanup.sh"]
  }

  # If anything above fails, still download whatever reports exist so we can see why.
  error-cleanup-provisioner "file" {
    direction   = "download"
    source      = "/tmp/factory/out/"
    destination = "${path.root}/out/"
  }

  post-processor "manifest" {
    output     = "${path.root}/out/packer-manifest.json"
    strip_path = true
    custom_data = {
      version    = var.version
      git_commit = var.git_commit
      source_ami = var.source_ami
    }
  }
}
