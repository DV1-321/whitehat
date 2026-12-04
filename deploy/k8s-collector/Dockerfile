# syntax=docker/dockerfile:1
#
# The collector's image from a released program, with nothing compiled here.
# Put the file "whitehat" from whitehat-<version>-linux-amd64.zip (check the
# zip against SHA256SUMS.txt first) next to this file, then:
#
#   docker build -t whitehat:<version> deploy/k8s-collector
#
# To build from the source instead, with the tests run inside the build, use
# deploy/docker/Dockerfile.
#
# Static, no shell, no package manager, runs as uid 65532.
FROM gcr.io/distroless/static-debian13:nonroot
COPY --chmod=0755 whitehat /whitehat
USER 65532:65532
ENTRYPOINT ["/whitehat"]
CMD ["version"]