#!/bin/bash
# Builds the program files for amd64 and arm64. Needs Go 1.24 or newer and no
# other dependencies.
set -euo pipefail
cd "$(dirname "$0")"
version=$(cat VERSION)
go vet ./...
go test ./...
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -X github.com/basteyy/xzit-maddy-gui/internal/util.Version=$version" \
    -o "bin/xzit-maddy-gui-linux-$arch" .
done
(cd bin && sha256sum xzit-maddy-gui-linux-* > SHA256SUMS)
ls -l bin
