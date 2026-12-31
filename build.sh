#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p dist

CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/fs-admin-linux-arm64 .
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/fs-admin-linux-amd64 .

ls -lh dist/fs-admin-linux-arm64 dist/fs-admin-linux-amd64
sha256sum dist/fs-admin-linux-arm64 dist/fs-admin-linux-amd64
