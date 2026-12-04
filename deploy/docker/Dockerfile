# syntax=docker/dockerfile:1
#
# Build from the repository root:
#   docker build -f deploy/docker/Dockerfile -t whitehat:0.3.15 .
#
# The image runs "feeds update" and "assess" only. The collector runs on each
# host, not in a container, because it needs to see the host.
#
# Before relying on this outside a lab, pin both base images by digest
# (image@sha256:...) so a changed upstream image cannot slip in.

ARG GO_VERSION=1.27
FROM golang:${GO_VERSION} AS build
WORKDIR /src
COPY . .
ARG VERSION=0.3.15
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
