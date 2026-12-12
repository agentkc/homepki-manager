#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
umask 077
go test -count=1 ./...
go vet ./...
mkdir -p build
CGO_ENABLED=0 go build -trimpath -o build/homepkimanager .
./build/homepkimanager -introspect
sha256sum build/homepkimanager
