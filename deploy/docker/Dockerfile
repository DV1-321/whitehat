# syntax=docker/dockerfile:1
#
# Build from the repository root:
#   docker build -f deploy/docker/Dockerfile -t whitehat:0.3.24 .
#
# The image runs "feeds update", "assess" and "collect-k8s" (the read of the
# cluster it runs in; see docs/K8S.md). The collector for a computer runs on
# that computer, not in a container, because it needs to see the host.
#
# Before relying on this outside a lab, pin both base images by digest
# (image@sha256:...) so a changed upstream image cannot slip in.

ARG GO_VERSION=1.27
FROM golang:${GO_VERSION} AS build
WORKDIR /src
COPY . .
ARG VERSION=0.3.24
# The tests run inside the build: an image is only produced if they pass.
RUN CGO_ENABLED=0 go test ./... \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" -o /out/whitehat ./cmd/whitehat

# Static, no shell, no package manager, runs as uid 65532.
FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/whitehat /whitehat
COPY --from=build /src/skills /skills
ENV WHITEHAT_DATA=/data
USER 65532:65532
ENTRYPOINT ["/whitehat"]
CMD ["version"]
