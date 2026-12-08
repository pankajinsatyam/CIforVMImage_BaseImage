# Golden container base image (Red Hat UBI 9 minimal), hardened by the image factory.
# The pipeline passes BASE_IMAGE as a digest-pinned reference taken from base/container-base.lock,
# so the same commit always builds on exactly the same base.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}

ARG VERSION=dev
ARG VCS_REF=unknown
ARG BASE_DIGEST=unknown
ARG BUILD_DATE=unknown

# Labels let anyone trace the image back to its commit and its base.
LABEL org.opencontainers.image.title="golden-ubi9-minimal" \
      org.opencontainers.image.description="Hardened golden base image built by golden-image-factory" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.base.name="registry.access.redhat.com/ubi9/ubi-minimal" \
      org.opencontainers.image.base.digest="${BASE_DIGEST}"

# Hardening (CIS Docker benchmark, section 4), all in one layer:
#  - apply the latest Red Hat security fixes
#  - create a fixed non-root user (uid/gid 10001) with no login shell
#  - strip setuid/setgid bits so nothing can escalate to root
#  - remove the helper packages we only needed for these steps
#  - clear package-manager caches and logs
USER 0
RUN set -eux; \
    microdnf -y update --nodocs --setopt=install_weak_deps=0; \
    microdnf -y install --nodocs --setopt=install_weak_deps=0 shadow-utils findutils; \
    groupadd --gid 10001 app; \
    useradd --uid 10001 --gid 10001 --home-dir /home/app --create-home --shell /sbin/nologin app; \
    find / -xdev -type f -perm /6000 -exec chmod a-s {} +; \
    microdnf -y remove shadow-utils findutils; \
    microdnf clean all; \
    rm -rf /var/cache/dnf /var/cache/yum /var/log/dnf* /var/lib/dnf/history* /tmp/*; \
    chmod 0750 /home/app

ENV HOME=/home/app \
    LANG=C.UTF-8

WORKDIR /home/app

# Run as the non-root user by default. Images built FROM this one inherit it.
USER 10001:10001

CMD ["/bin/bash"]
