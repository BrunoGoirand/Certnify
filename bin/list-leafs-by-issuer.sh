#!/usr/bin/env bash
#
# Certnify — PKI Toolkit © 2025 Bruno Goirand
# Licensed under MIT (SPDX-License-Identifier: MIT)
# Part of the Certnify PKI Toolkit — https://github.com/brunogoirand/certnify
#
set -euo pipefail
# shellcheck source=bin/pki-env.sh
source "$(dirname "$0")/pki-env.sh"
pki_begin read

# ------------------------------------------------------------
# List the leaves issued by an intermediate (from index.txt).
# Defaults to the newest LEGACY authority (after a rollover).
#
# Inputs (env):
#   KIND=web|auth|code|smime|archive   (or INT_DIR=... to select explicitly)
#   INT_DIR="intm-web-ca-legacy-<TS>"  (takes precedence when set)
#   INCLUDE_REVOKED=0                  (1 includes R rows)
#   INCLUDE_EXPIRED=0                  (1 includes E rows)
#   OUT=out/web-leafs-<TS>.tsv         (optional; automatic when empty)
#
# TSV output:
#   SERIAL \t NOTAFTER(UTC) \t CN \t CERT_PATH
# ------------------------------------------------------------

: "${INCLUDE_REVOKED:=0}"
: "${INCLUDE_EXPIRED:=0}"

# 1) Resolve the source directory (newest legacy by default)
ts=""
if [[ -n "${INT_DIR:-}" ]]; then
  : # keep the explicit INT_DIR
else
  [[ -n "${KIND:-}" ]] || die "Spécifie INT_DIR=... ou KIND=..."
  latest_legacy="$(latest_legacy_dir "$KIND")"
  if [[ -n "$latest_legacy" ]]; then
    INT_DIR="$latest_legacy"
    # The default output name carries the suffix after "-legacy-".
    ts="${latest_legacy#intm-"${KIND}"-ca-legacy-}"
  else
    # No legacy authority: read the active one
    INT_DIR="intm-${KIND}-ca"
  fi
fi

INT_DIR="$(resolve_authority "$INT_DIR")"
check_authority_paths "$INT_DIR"
INDEX="${INT_DIR}/index.txt"
[[ -f "$INDEX" ]] || die "index.txt introuvable: $INDEX"

# 2) Infer a missing KIND (used to name OUT)
if [[ -z "${KIND:-}" ]]; then
  KIND="$(sed -n 's/^intm-\([^/]*\)-ca.*$/\1/p' <<<"$(basename "$INT_DIR")" || true)"
fi

# 3) Output file name (an explicit OUT is kept)
if [[ -z "${OUT:-}" ]]; then
  if [[ -n "$ts" && -n "${KIND:-}" ]]; then
    OUT="out/${KIND}-leafs-${ts}.tsv"
  elif [[ -n "${KIND:-}" ]]; then
    OUT="out/${KIND}-leafs.tsv"
  else
    OUT="out/leafs.tsv"
  fi
fi

# Admit the destination before starting a durable write transaction. The flat
# namespace cannot contain authorities, recovery journals, or path aliases.
if [[ "$OUT" != "-" ]]; then
  OUT="$(inventory_output_path "$OUT")"
fi

# Validate the entire selection before publishing or replacing an inventory.
TMP_LIST="$(pki_mktemp)"
TMP_EXPORT=""
trap 'rc=$?; rm -f "$TMP_LIST"; [[ -z "$TMP_EXPORT" ]] || rm -f "$TMP_EXPORT"; pki_exit "$rc"' EXIT
INCLUDE_REVOKED="$INCLUDE_REVOKED" INCLUDE_EXPIRED="$INCLUDE_EXPIRED" \
  pki_records list "$INDEX" > "$TMP_LIST"
info "Listing from index: $INDEX" >&2
if [[ "$OUT" == "-" ]]; then
  cat "$TMP_LIST"
else
  durability_begin || die "Cannot establish durable inventory intent"
  mkdir -p "$ROOT_DIR/out"
  TMP_EXPORT="$(mktemp "$ROOT_DIR/out/.inventory.XXXXXX")"
  install -m 600 "$TMP_LIST" "$TMP_EXPORT"
  # Same-directory rename replaces the directory entry, never a linked inode.
  mv -f "$TMP_EXPORT" "$OUT"
  TMP_EXPORT=""
  info "Inventory written: $OUT" >&2
fi
exit 0
