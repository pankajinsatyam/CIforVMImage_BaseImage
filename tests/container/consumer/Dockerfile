# A tiny "app team" image built FROM the golden base. The tests build and run it to prove
# that consumers can use the golden image and still run as non-root.
ARG GOLDEN_IMAGE
FROM ${GOLDEN_IMAGE}
COPY hello.sh /home/app/hello.sh
CMD ["/bin/bash", "/home/app/hello.sh"]
