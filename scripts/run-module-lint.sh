#!/usr/bin/env bash
# golangci-lint for every module, each on its own.
#
# `golangci-lint run ./...` at the root lints the ROOT MODULE ONLY: ./...
# does not cross a nested go.mod, so brainpool, ecparams, ed448, jcs and
# pkcs11pool went unlinted entirely. Used by `make lint` and by CI.
#
# Exits non-zero, naming the module, after running every module - one
# module's findings should not hide another's.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1
# shellcheck source=scripts/lib-modules.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib-modules.sh"

GOLINT=${GOLINT:-golangci-lint}
if ! command -v "$GOLINT" >/dev/null 2>&1; then
    echo "golangci-lint not installed. Run: make tools" >&2
    exit 1
fi

failed=()
while read -r m; do
    echo "== linting module $m"
    (cd "$m" && "$GOLINT" run "$@" ./...) || failed+=("$m")
done < <(discover_modules)

if [[ ${#failed[@]} -ne 0 ]]; then
    echo "ERROR: golangci-lint failed in: ${failed[*]}" >&2
    exit 1
fi
