#!/usr/bin/env bash
# Prints discover_modules as a JSON array, for a GitHub Actions matrix.
# Keeps the module list in one place: CI does not hardcode it.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1
# shellcheck source=scripts/lib-modules.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib-modules.sh"
discover_modules | awk 'BEGIN{printf "["} {printf "%s\"%s\"", (NR>1 ? "," : ""), $0} END{print "]"}'
