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

archive_mode="$(printf '%s' "${ARCHIVE_MODE:-legacy}" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
case "$archive_mode" in
  legacy|"")
    default_profile="archive"
    ;;
  seal)
    default_profile="archive_seal"
    ;;
  timestamp|timestamping)
    default_profile="timestamping"
    ;;
  *)
    echo "[ERR] Invalid ARCHIVE_MODE: '${ARCHIVE_MODE}' (expected: legacy, seal, or timestamp)" >&2
    exit 1
    ;;
esac

# Only ACTION=doc is set here; gen-leaf does the rest.
# PROFILE is still accepted for compatibility, but gen-leaf reads EXT_SECTION.
env ACTION="doc" CN="${CN}" \
  SAN="${SAN:-}" DAYS="${DAYS:-3600}" \
  PROFILE="${PROFILE:-$default_profile}" EXT_SECTION="${EXT_SECTION:-${PROFILE:-$default_profile}}" \
  "${SCRIPT_DIR}/gen-leaf.sh"
