#!/bin/bash
# Builds the program files for amd64 and arm64. Needs Go 1.24 or newer and no
# other dependencies.
set -euo pipefail
cd "$(dirname "$0")"
command -v go >/dev/null || { echo "Go is not installed. You do not need it: bin/ already contains the finished programs, just run ./install.sh" >&2; exit 1; }
version=$(cat VERSION)
build=$(date -u +%Y-%m-%dT%H:%MZ)
go vet ./...
go test ./...
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -X xzit.de/maddy-xzitgui/internal/util.Version=$version -X xzit.de/maddy-xzitgui/internal/util.Build=$build" \
    -o "bin/maddy-xzitgui-linux-$arch" .
done
(cd bin && sha256sum maddy-xzitgui-linux-* > SHA256SUMS)
ls -l bin
