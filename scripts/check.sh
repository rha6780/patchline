#!/usr/bin/env bash
# Runs a Go check the way CI does. Used by the pre-commit hooks
# (.pre-commit-config.yaml) and `make lint`.
#
#   scripts/check.sh fmt|vet|lint|test
#
# Each check uses the local go / golangci-lint when installed, otherwise
# the same tool in Docker, so the hooks work on a machine without Go.
#
# Environment:
#   GO_IMAGE    Go image (default: golang:1.27.4)
#   LINT_IMAGE  golangci-lint image (default: golangci/golangci-lint:v2.15.0)
set -euo pipefail

GO_IMAGE="${GO_IMAGE:-golang:1.27.4}"
LINT_IMAGE="${LINT_IMAGE:-golangci/golangci-lint:v2.15.0}"
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

# in_docker IMAGE CMD... runs CMD in IMAGE with the repository and shared
# module and build caches mounted.
in_docker() {
	local image="$1"
	shift
	if ! command -v docker >/dev/null 2>&1; then
		echo "check.sh: neither the tool nor docker is installed" >&2
		exit 1
	fi
	docker run --rm -v "$root":/src -w /src \
		-v patchline-gomod:/go/pkg/mod -v patchline-gocache:/root/.cache/go-build \
		-v patchline-lintcache:/root/.cache/golangci-lint \
		"$image" "$@"
}

go_run() {
	if command -v go >/dev/null 2>&1; then
		"$@"
	else
		in_docker "$GO_IMAGE" "$@"
	fi
}

case "${1:-}" in
fmt)
	# gofmt -l prints the files that need formatting; fail when any do.
	out="$(go_run gofmt -l cmd internal)"
	if [ -n "$out" ]; then
		echo "gofmt: run make fmt:" >&2
		echo "$out" >&2
		exit 1
	fi
	;;
vet)
	go_run go vet ./...
	;;
lint)
	if command -v golangci-lint >/dev/null 2>&1; then
		golangci-lint run ./...
	else
		in_docker "$LINT_IMAGE" golangci-lint run ./...
	fi
	;;
test)
	go_run go test ./...
	;;
*)
	echo "usage: scripts/check.sh fmt|vet|lint|test" >&2
	exit 2
	;;
esac
