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

# Only ACTION=dev is set here; gen-leaf does the rest.
# PROFILE is still accepted for compatibility, but gen-leaf reads EXT_SECTION.
env ACTION="dev" CN="${CN}" \
  SAN="${SAN:-}" DAYS="${DAYS:-730}" \
  PROFILE="${PROFILE:-code_sign}" EXT_SECTION="${EXT_SECTION:-${PROFILE:-code_sign}}" \
  "${SCRIPT_DIR}/gen-leaf.sh"
