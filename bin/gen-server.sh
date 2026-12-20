#!/usr/bin/env bash
#
# Certnify — PKI Toolkit © 2025 Bruno Goirand
# Licensed under MIT (SPDX-License-Identifier: MIT)
# Part of the Certnify PKI Toolkit — https://github.com/brunogoirand/certnify
#
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
# shellcheck source=bin/pki-env.sh
source "${SCRIPT_DIR}/pki-env.sh"

# Require CN here; gen-leaf would otherwise only check it when building the DN
: "${CN:?Common Name (CN) required}"

env ACTION="server" CN="${CN}" \
  SAN="${SAN:-}" DAYS="${DAYS:-397}" \
  PROFILE="${PROFILE:-}" EXT_SECTION="${EXT_SECTION:-${PROFILE:-}}" \
  "${SCRIPT_DIR}/gen-leaf.sh"
