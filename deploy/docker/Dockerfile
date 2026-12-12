# syntax=docker/dockerfile:1
#
# Each release publishes this image as ghcr.io/dv1-321/whitehat:<version>, for
# amd64 and arm64 (.github/workflows/image.yml). To build your own, from the
# repository root:
#   docker build -f deploy/docker/Dockerfile -t whitehat:0.3.51 .
#
# The image runs "feeds update", "assess" and "collect-k8s" (the read of the
# cluster it runs in; see docs/K8S.md). The collector for a computer runs on
# that computer, not in a container, because it needs to see the host.
#
# Before relying on this outside a lab, pin both base images by digest
# (image@sha256:...) so a changed upstream image cannot slip in.

ARG GO_VERSION=1.27
# The build stage runs on the builder's own processor and compiles for the
# target one, so an arm64 image needs no emulation.
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION} AS build
WORKDIR /src
COPY . .
ARG VERSION=0.3.51
ARG TARGETOS=linux
ARG TARGETARCH
# The golang image says GOTOOLCHAIN=local, which would build with whatever Go it
# carries. auto honours the toolchain line of go.mod instead: when the image is
# older, the go command fetches that release (checked against sum.golang.org),
# so the image never carries a Go library weakness that release fixed.
ENV GOTOOLCHAIN=auto
# The tests run inside the build: an image is only produced if they pass.
RUN CGO_ENABLED=0 go test ./... \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" -o /out/whitehat ./cmd/whitehat

# Static, no shell, no package manager, runs as uid 65532.
FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/whitehat /whitehat
COPY --from=build /src/skills /skills
LABEL org.opencontainers.image.source="https://github.com/DV1-321/whitehat" \
      org.opencontainers.image.description="whitehat: a defensive home-network security agent" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV WHITEHAT_DATA=/data
USER 65532:65532
ENTRYPOINT ["/whitehat"]
CMD ["version"]
