#!/usr/bin/env bash
# ===============================================================
#  Certnify — PKI Toolkit
#  Copyright (c) 2025 Bruno Goirand
#
#  This file is part of the Certnify PKI Toolkit.
#  Certnify simplifies the creation and management of private
#  certification authorities (root, intermediates, and leafs),
#  following modern PKI best practices.
#
#  License: SPDX-License-Identifier: MIT
#  Permission is hereby granted, free of charge, to any person
#  obtaining a copy of this software and associated documentation
#  files (the “Software”), to deal in the Software without restriction,
#  including without limitation the rights to use, copy, modify,
#  merge, publish, distribute, sublicense, and/or sell copies of
#  the Software, subject to the inclusion of this notice in all
#  copies or substantial portions of the Software.
#
#  THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND,
#  EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
#  OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
#  NONINFRINGEMENT.
#
#  Project: https://github.com/brunogoirand/certnify
# ===============================================================

# ---------------------------------------------------------------
#  Options and Environment Variables
# ---------------------------------------------------------------
#
#  ── Identity / DN Fields ─────────────────────────────────────
#  CN="<common name>"            # e.g., app.example.com or user@example.com
#  O="<organization>"            # Optional, organization name
#  OU="<org unit>"               # Optional, department/division
#  C="<country>"                 # Optional, 2-letter ISO code (e.g., FR)
#  DN_MAXLEN=128                 # Max DN component length (default: 128)
#
#  ── Certificate Profile / Purpose ─────────────────────────────
#  ACTION="server|user|dev|email|doc"   # Preferred mode selector
#  TYPE="server|user|dev|email|doc"     # Legacy alias (maps to ACTION)
#  EXT_SECTION="<openssl.cnf section>"  # Overrides default section
#
#  Defaults by ACTION:
#    server → EXT_SECTION=server_cert, DAYS=397
#    user   → EXT_SECTION=client_cert, DAYS=825
#    dev    → EXT_SECTION=code_sign,   DAYS=730
#    email  → EXT_SECTION=smime,       DAYS=730
#    doc    → EXT_SECTION=archive,     DAYS=3600
#
#  ── Intermediate Selection ────────────────────────────────────
#  INT_DIR="intm-web-ca"         # Full or relative path to intermediate
#  KIND="web|auth|code|smime|archive"  # Shorthand to derive INT_DIR
#
#  ── SAN (Subject Alternative Names) ───────────────────────────
#  SAN="DNS:example.com,IP:10.0.0.1,email:admin@example.com"
#      # Legacy combined syntax (auto-split into SAN_DNS/IP/EMAIL/URI)
#
#  SAN_DNS="example.com,www.example.com"     # Comma-separated DNS list
#  SAN_IP="127.0.0.1,10.0.0.10"              # Comma-separated IPs
#  SAN_EMAIL="admin@example.com,security@example.com"
#  SAN_URI="https://example.com,urn:uuid:1234..."
#
#  ── Key Generation ────────────────────────────────────────────
#  KEY_ALG="ML-DSA-65|ML-DSA-44|ML-DSA-87|SLH-DSA-*|RSA|EC|EDDSA"   # Algorithm (default: ML-DSA-65)
#  KEY_SIZE="2048|4096"          # RSA key size (default: 4096)
#  KEY_CURVE="prime256v1|secp384r1"   # EC curve (default: prime256v1)
#  KEY_EDDSA="Ed25519|Ed448"     # For EdDSA (default: Ed25519)
#
#  FORCE_NEW_KEY=1               # Régénère une nouvelle clé privée même si private/<CN>.key.pem existe (sauvegarde .bak auto)
#  FORCE_NEW_KEY=rotate          # N’écrase rien : nouvelle clé/CSR/cert sous <CN>-<tag>, puis renommés en <CN>-<SERIAL> après émission
#
#  ── Validity / Lifetime ───────────────────────────────────────
#  DAYS=825                      # Leaf validity (default depends on ACTION)
#
#  ── Behaviour / Safety Switches ───────────────────────────────
#  ALLOW_DUPLICATE_CN=1          # Skip duplicate CN check
#  ALLOW_SIGN_WITH_REVOKED_INT=1 # Force issuance even if intermediate revoked
#  AUTO_UPDATEDB=1               # Auto-update OpenSSL DB (default: 1)
#  REFRESH_CRL_BEFORE_ISSUE=1    # Rebuild CRL before issuing (default: 0)
#  CRL_DAYS=7                    # CRL validity in days (default: 7)
#
#  ── Output Control ────────────────────────────────────────────
#  QUIET_OPENSSL=1               # Suppress OpenSSL chatter (default: 1)
#
#  ── File Layout (resolved automatically) ──────────────────────
#  KEY_PATH="intm-*/private/<CN>.key.pem"
#  CSR_PATH="intm-*/csr/<CN>.csr.pem"
#  CRT_PATH="intm-*/certs/<CN>.cert.pem"
#  CHAIN_PATH="intm-*/certs/<CN>.fullchain.cert.pem"
#
#  ── Examples ──────────────────────────────────────────────────
#  make server CN="app.example.com" KIND="web"
#  make user   CN="user@example.com" KIND="auth"
#  make dev    CN="signer" KIND="code" SAN_URI="urn:signer:1234"
#  make email  CN="contact@example.com" KIND="smime"
#  make doc    CN="archive-2025" KIND="archive"
#
# ---------------------------------------------------------------
set -euo pipefail
# shellcheck source=bin/pki-env.sh
source "$(dirname "$0")/pki-env.sh"
pki_begin

REQ_CNF_TMP=""
REQ_CNF_DN=""
EXT_SECTION="${EXT_SECTION:-${PROFILE:-}}"
EXT_SECTION_USER_SET=0
[[ -n "${EXT_SECTION:-}" ]] && EXT_SECTION_USER_SET=1
cleanup() {
  [[ -n "$REQ_CNF_TMP" ]] && rm -f "$REQ_CNF_TMP"
  [[ -n "$REQ_CNF_DN"  ]] && rm -f "$REQ_CNF_DN"
  return 0
}
trap 'rc=$?; cleanup; pki_exit "$rc"' EXIT

# --- Action-aware mode (server|user|dev|email|doc) ---
# Priorité à ACTION; TYPE reste supporté pour compat (TYPE=server → ACTION=server)
ACTION="${ACTION:-${TYPE:-}}"

if [[ -n "$ACTION" ]]; then
  # mapping strict et INT_DIR cohérent (via pki-env.sh)
  require_int_dir_for_action "$ACTION"

  # Défauts par action (overridables par l'env appelant)
  case "$ACTION" in
    server)
      : "${EXT_SECTION:=server_cert}"
      : "${DAYS:=397}"
      ;;
    user)
      # selon ta conf openssl.cnf: client_cert | usr_cert
      : "${EXT_SECTION:=client_cert}"
      : "${DAYS:=825}"
      ;;
    dev)
      : "${EXT_SECTION:=code_sign}"
      : "${DAYS:=730}"
      ;;
    email)
      : "${EXT_SECTION:=smime}"
      : "${DAYS:=730}"
      ;;
    doc)
      : "${EXT_SECTION:=archive}"
      : "${DAYS:=3600}"
      ;;
    generic)
      [[ "$EXT_SECTION_USER_SET" == 1 ]] || die "Generic issuance requires PROFILE or EXT_SECTION"
      : "${DAYS:=397}"
      ;;
    *)
      die "Action inconnue: '$ACTION' (attendu: server|user|dev|email|doc|generic)"
      ;;
  esac

fi

# ---- Inputs / defaults ----
CN="${CN:-example.com}"
C="${C:-}"
O="${O:-}"
OU="${OU:-}"
DN_MAXLEN="${DN_MAXLEN:-128}"

# ---- Behaviour / Safety Switches ----
# 0 (défaut)  : comportement normal
# 1           : force une nouvelle clé (sauvegarde l’ancienne en .bak)
# rotate      : garde l’ancienne intacte et écrit la nouvelle série (key/csr/cert) sous un suffixe
FORCE_NEW_KEY="${FORCE_NEW_KEY:-0}"   # 0|1|rotate

# trim/normalize
KEY_ALG="$(echo "${KEY_ALG:-ML-DSA-65}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | tr '[:lower:]' '[:upper:]')"
# used if RSA only
KEY_SIZE="$(echo "${KEY_SIZE:-4096}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
# used if EC: prime256v1|secp384r1
KEY_CURVE="$(echo "${KEY_CURVE:-prime256v1}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
# used if EdDSA: Ed25519 | Ed448
KEY_EDDSA="$(echo "${KEY_EDDSA:-Ed25519}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"

# SANs (comma-separated lists)
#   SAN_DNS="example.com,www.example.com"
#   SAN_IP="127.0.0.1,10.0.0.10"
#   SAN_EMAIL="admin@example.com,security@example.com"
#   SAN_URI="https://example.com,urn:uuid:..."
SAN_DNS="${SAN_DNS:-}"
SAN_IP="${SAN_IP:-}"
SAN_EMAIL="${SAN_EMAIL:-}"
SAN_URI="${SAN_URI:-}"

normalize_key_request
if [[ -z "${CERTNIFY_MIGRATION_SOURCE:-}" ]]; then prepare_sans; fi

DAYS="${DAYS:-397}"

# Extension section from intermediate cnf (e.g., server_cert, client_cert)
EXT_SECTION="${EXT_SECTION:-server_cert}"

# Reduce OpenSSL chatter by default (align with gen-root.sh)
QUIET_OPENSSL="${QUIET_OPENSSL:-1}"

# ---- Resolve intermediate dir ----
# Si ACTION est défini, require_int_dir_for_action a déjà résolu/validé.
# Sinon, on retombe sur la même logique partagée que le reste du toolkit.
if [[ -z "${INT_DIR:-}" && -z "${KIND:-}" ]]; then
  die "INT_DIR manquant (ou fournis ACTION/KIND pour résolution) ; ex: INT_DIR=intm-web-ca ou INT_DIR=internet"
fi

if [[ -z "${ACTION:-}" ]]; then
  if [[ -n "${INT_DIR:-}" ]]; then
    INT_DIR="$(normalize_int_dir "$INT_DIR")"
    ensure_safe_int_dir "$INT_DIR"
    if [[ -z "${KIND:-}" ]]; then
      KIND="$(kind_from_int_dir "$INT_DIR")"
    fi
  else
    INT_DIR="$(resolve_authority "intm-${KIND}-ca")"
    ensure_safe_int_dir "$INT_DIR"
  fi
fi

INT_DIR="$(resolve_authority "$INT_DIR")"
info "Using intermediate directory: ${INT_DIR}"

# ---- Validate DN ----
CN="$(validate_component_utf8 "CN" "$CN" "$DN_MAXLEN")"
O="$(validate_component_utf8  "O"  "$O"  "$DN_MAXLEN")"
OU="$(validate_component_utf8 "OU" "$OU" "$DN_MAXLEN")"
C="$(validate_country_iso "$C")"

# ---- Paths & layout ----
cd "$ROOT_DIR"
int_lock_name="$(printf '%s' "$INT_DIR" | tr '/ ' '__')"
acquire_lock root-ca
open_authority_state "$INT_DIR"
open_authority_state root
check_next_serial "$INT_DIR"

# Always force INT_CNF to match INT_DIR
INT_CNF="$ROOT_DIR/$INT_DIR/openssl.cnf"
[[ -f "$INT_CNF" ]] || die "Intermediate openssl.cnf not found: $INT_CNF (create the intermediate first)"

check_config "$INT_DIR"
check_config root

MIGRATION_CA_ARGS=()
if [[ -n "${CERTNIFY_MIGRATION_SOURCE:-}" ]]; then
  source "$CERTNIFY_SOURCE_DIR/bin/pki-migration.sh"
  migration_load "$CERTNIFY_MIGRATION_SOURCE" "${SERIAL:?}" "$CN" "${EXPIRES:?}"
  migration_preflight "$INT_DIR"
  MIGRATION_CA_ARGS=(-preserveDN)
fi

# ---- Rotate mode (chemin suffixé) ----
ROTATE_MODE=0
ROTATE_TAG=""
if [[ "${FORCE_NEW_KEY:-0}" == "rotate" ]]; then
  ROTATE_MODE=1
  ROTATE_TAG="r$(date +%Y%m%d%H%M%S 2>/dev/null || date +%s)-$$"
fi

# Base des noms de fichiers pour cette émission
ARTIFACT_STEM="$(leaf_stem "$CN")"
BASE_CN="$ARTIFACT_STEM"
if [[ "$ROTATE_MODE" == "1" ]]; then
  BASE_CN="rot-${ROTATE_TAG}-${ARTIFACT_STEM}"
fi

KEY_PATH="$INT_DIR/private/${BASE_CN}.key.pem"
CSR_PATH="$INT_DIR/csr/${BASE_CN}.csr.pem"
CRT_PATH="$INT_DIR/certs/${BASE_CN}.cert.pem"

authority_path "$INT_DIR" "private/${BASE_CN}.key.pem" >/dev/null
authority_path "$INT_DIR" "csr/${BASE_CN}.csr.pem" >/dev/null
authority_path "$INT_DIR" "certs/${BASE_CN}.cert.pem" >/dev/null

# Determine policy from the key that will actually be used, before maintenance.
effective_alg="$KEY_ALG"
if [[ -s "$KEY_PATH" && "$FORCE_NEW_KEY" == 0 ]]; then
  assert_private_key_policy "$KEY_PATH"; effective_alg="$DETECTED_KEY_ALG"
  refuse_compromised_leaf_key "$INT_DIR" "$KEY_PATH"
else
  check_key_generation_policy "$KEY_ALG" "$KEY_SIZE" "$KEY_CURVE"
fi
select_leaf_policy "$effective_alg"
issuance_category_preflight
claim_leaf_name check
if [[ ! -s "$KEY_PATH" || "$FORCE_NEW_KEY" != 0 ]]; then check_signing_capability "$KEY_ALG"; fi

# ---- Build a transient req config with DN and SAN ----
REQ_CNF_TMP="$(mktemp)"
REQ_CNF_DN="$(mktemp)"

# 1) Start from intermediate CNF (must contain req/req_distinguished_name and placeholders)
cp "$INT_CNF" "$REQ_CNF_TMP"

# 2) Render DN placeholders and drop empty DN lines
render_req_cnf_with_dn "$REQ_CNF_TMP" "$REQ_CNF_DN" "$C" "$O" "$OU" "$CN"

# Normalize SAN lists to unique values (order-preserving)
SAN_DNS="$(dedup_csv "${SAN_DNS}")"
SAN_IP="$(dedup_csv "${SAN_IP}")"
SAN_EMAIL="$(dedup_csv "${SAN_EMAIL}")"
SAN_URI="$(dedup_csv "${SAN_URI}")"

# 3) Append SAN section if provided (any of SAN_* present)
if [[ -n "$SAN_DNS" || -n "$SAN_IP" || -n "$SAN_EMAIL" || -n "${SAN_URI:-}" ]]; then
  {
    echo ""
    echo "[ certnify_request_san ]"
    echo "subjectAltName = @certnify_request_names"
    echo ""
    echo "[ certnify_request_names ]"
  } >> "$REQ_CNF_DN"

  idx=1

  # DNS entries
  if [[ -n "$SAN_DNS" ]]; then
    IFS=',' read -r -a _dns <<< "$SAN_DNS"
    for d in "${_dns[@]}"; do
      d="$(trim_spaces "$d")"; [[ -z "$d" ]] && continue
      printf "DNS.%d = %s\n" "$idx" "$(cnf_quote "$d")" >> "$REQ_CNF_DN"
      idx=$((idx + 1))
    done
  fi

  # IP entries
  if [[ -n "$SAN_IP" ]]; then
    IFS=',' read -r -a _ips <<< "$SAN_IP"
    for ip in "${_ips[@]}"; do
      ip="$(trim_spaces "$ip")"; [[ -z "$ip" ]] && continue
      printf "IP.%d = %s\n" "$idx" "$(cnf_quote "$ip")" >> "$REQ_CNF_DN"
      idx=$((idx + 1))
    done
  fi

  # Email entries
  if [[ -n "$SAN_EMAIL" ]]; then
    IFS=',' read -r -a _mails <<< "$SAN_EMAIL"
    for em in "${_mails[@]}"; do
      em="$(trim_spaces "$em")"; [[ -z "$em" ]] && continue
      printf "email.%d = %s\n" "$idx" "$(cnf_quote "$em")" >> "$REQ_CNF_DN"
      idx=$((idx + 1))
    done
  fi

  # URI entries (nouveau)
  if [[ -n "$SAN_URI" ]]; then
    IFS=',' read -r -a _uris <<< "$SAN_URI"
    for u in "${_uris[@]}"; do
      u="$(trim_spaces "$u")"; [[ -z "$u" ]] && continue
      printf "URI.%d = %s\n" "$idx" "$(cnf_quote "$u")" >> "$REQ_CNF_DN"
      idx=$((idx + 1))
    done
  fi
fi

if [[ -n "${CERTNIFY_MIGRATION_SOURCE:-}" ]]; then
  EXPECTED_SANS="$(san_names certificate "$MIGRATION_CERT")"
else
  EXPECTED_SANS="$(expected_leaf_sans)" || die "Cannot validate requested/profile SANs"
fi

# ---- Preflight: block issuance if intermediate is revoked/disabled ----
INT_CA_CERT="$INT_DIR/certs/ca.cert.pem"
INT_DISABLED_FLAG="$INT_DIR/.disabled"
[[ -f "$INT_CA_CERT" ]] || die "Missing intermediate CA cert: $INT_CA_CERT"

# 1) Simple kill-switch file (set by your revoke-all script)
if [[ -f "$INT_DISABLED_FLAG" && "${ALLOW_SIGN_WITH_REVOKED_INT:-0}" != "1" ]]; then
  die "Issuance disabled for '$INT_DIR' (found $INT_DISABLED_FLAG). Set ALLOW_SIGN_WITH_REVOKED_INT=1 to override."
fi

# 2) Check root DB for this intermediate's serial marked as revoked
INT_SERIAL_HEX="$("$OPENSSL" x509 -in "$INT_CA_CERT" -noout -serial 2>/dev/null | sed 's/^serial=//I' | tr '[:lower:]' '[:upper:]')"
ROOT_INDEX="$ROOT_DIR/root/index.txt"
if [[ -n "$INT_SERIAL_HEX" && -f "$ROOT_INDEX" ]]; then
  INT_STATUS_IN_ROOT="$(awk -v s="$INT_SERIAL_HEX" 'BEGIN{FS=OFS="\t"} $4==s{print $1; exit}' "$ROOT_INDEX" || true)"
  if [[ "$INT_STATUS_IN_ROOT" == "R" && "${ALLOW_SIGN_WITH_REVOKED_INT:-0}" != "1" ]]; then
    die "Intermediate '$INT_DIR' is revoked in root (serial=$INT_SERIAL_HEX). Refusing to issue. Set ALLOW_SIGN_WITH_REVOKED_INT=1 to override."
  fi
fi

# ---- Preflight: ensure intermediate cert matches its private key ----
INT_CA_CERT="$INT_DIR/certs/ca.cert.pem"
INT_CA_KEY="$INT_DIR/private/ca.key.pem"
[[ -f "$INT_CA_CERT" ]] || die "Missing intermediate CA cert: $INT_CA_CERT"
[[ -f "$INT_CA_KEY"  ]] || die "Missing intermediate CA key:  $INT_CA_KEY"

ca_pub_fp="$("$OPENSSL" x509 -in "$INT_CA_CERT" -noout -pubkey 2>/dev/null \
            | "$OPENSSL" pkey -pubin -outform DER 2>/dev/null \
            | "$OPENSSL" dgst -sha256 2>/dev/null | awk '{print $2}')"

key_pub_fp="$("$OPENSSL" pkey -in "$INT_CA_KEY" -pubout -outform DER 2>/dev/null \
             | "$OPENSSL" dgst -sha256 2>/dev/null | awk '{print $2}')"

if [[ -n "$ca_pub_fp" && -n "$key_pub_fp" && "$ca_pub_fp" != "$key_pub_fp" ]]; then
  warn "Intermediate CA certificate doesn't match its private key."
  warn "Fix: rotate the canonical files to a coherent pair:"
  warn "  openssl x509 -in '$INT_CA_CERT' -noout -serial"
  die  "Refusing to sign with a mismatched CA cert/key."
fi

assert_private_key_policy "$INT_CA_KEY"
issuance_validity "$ROOT_DIR/root/certs/ca.cert.pem" "$INT_CA_CERT"
archive_generation "$INT_DIR"
CURRENT_ISSUER_ID="$(certificate_id "$INT_CA_CERT")"
[[ -z "${CERTNIFY_EXPECTED_ISSUER:-}" || "$CERTNIFY_EXPECTED_ISSUER" == "$CURRENT_ISSUER_ID" ]] || die "Authority generation changed during batch"

# ---- Optional: refresh intermediate DB & CRL before duplicate check (Bash 3.2-safe) ----
# AUTO_UPDATEDB=1            → run "openssl ca -updatedb" to flip expired entries to 'E'
# REFRESH_CRL_BEFORE_ISSUE=0 → set to 1 to regenerate intermediate CRL right before issuing
AUTO_UPDATEDB="${AUTO_UPDATEDB:-1}"
REFRESH_CRL_BEFORE_ISSUE="${REFRESH_CRL_BEFORE_ISSUE:-0}"
CRL_DAYS="${CRL_DAYS:-7}"

# Reject malformed history/counters before optional database maintenance or keys.
PKI_RECORD_COUNTER="$(cat "$INT_DIR/serial")" pki_records serial "$INT_DIR/index.txt" >/dev/null

# Keep the index up-to-date (marks expired entries as 'E')
if [[ "$AUTO_UPDATEDB" == "1" ]]; then
  if [[ "$QUIET_OPENSSL" == "1" ]]; then
    "$OPENSSL" ca -config "$INT_CNF" -updatedb >/dev/null 2>&1 || die "updatedb failed before issuance; inspect index state"
  else
    "$OPENSSL" ca -config "$INT_CNF" -updatedb || die "updatedb failed before issuance; inspect index state"
  fi
fi

# Optionally refresh the intermediate CRL (does not affect duplicate logic)
if [[ "$REFRESH_CRL_BEFORE_ISSUE" == "1" ]]; then
  publish_crl "$INT_DIR" "$INT_DIR/certs/ca.cert.pem" "$INT_DIR/private/ca.key.pem" "$INT_DIR/crl/ca.crl.pem" -crldays "$CRL_DAYS" \
    || die "CRL maintenance failed before issuance"

fi

# ---- Preflight: refuse issuing if an active (non-expired, non-revoked) cert already exists for this CN ----
# Set ALLOW_DUPLICATE_CN=1 to bypass.
if [[ "${ALLOW_DUPLICATE_CN:-0}" != "1" ]]; then
  INT_INDEX="$INT_DIR/index.txt"
  [[ -f "$INT_INDEX" ]] || die "Missing intermediate index: $INT_INDEX"

  DUPS_TMP="$(mktemp -t dupcn.XXXXXX || mktemp)"
  if ! pki_records duplicates "$INT_INDEX" > "$DUPS_TMP"; then
    rm -f "$DUPS_TMP"
    die "Cannot safely select duplicate CNs from $INT_INDEX"
  fi

  # Iterate without mapfile (Bash 3.2): while-read over the temp file
  found=0
  DUP_LIST=""
  while IFS=$'\x1F' read -r serial filename; do
    [[ -z "$serial" ]] && continue
    found=1
    # If filename is 'unknown', show fallback newcerts/<serial>.pem for clarity
    if [[ "$filename" == "unknown" || -z "$filename" ]]; then
      disp_path="${INT_DIR}/newcerts/${serial}.pem"
    else
      disp_path="${INT_DIR}/${filename}"
    fi
    # Append with a real newline
    DUP_LIST="${DUP_LIST}  - serial=${serial} file=${disp_path}"$'\n'
  done < "$DUPS_TMP"
  rm -f "$DUPS_TMP"

  if [[ "$found" -eq 1 ]]; then
    # Build the error message with real newlines (no \n literals)
    msg="Refusing to issue: active certificate(s) for CN='${CN}' already exist in ${INT_INDEX}:"$'\n'"${DUP_LIST}"$'\n'"Use revoke first (bin/revoke-leaf.sh) or set ALLOW_DUPLICATE_CN=1 to override."
    die "$msg"
  fi
fi

# ---- Private key ----
CANON_LEAF_KEY=""
recovery_start "leaf authority=$INT_DIR CN=$CN"
recovery_note "key=$KEY_PATH csr=$CSR_PATH certificate=$CRT_PATH"
claim_leaf_name
# Si FORCE_NEW_KEY=1 et une clé existe, on la sauvegarde puis on régénère.
if [[ "${FORCE_NEW_KEY:-0}" == "1" ]]; then
  if [[ -s "$KEY_PATH" ]]; then
    ts="$(date +%Y%m%d%H%M%S 2>/dev/null || date +%s)"
    bak="${KEY_PATH%.key.pem}.key.${ts}.$$.bak.pem"
    authority_path "$INT_DIR" "$ROOT_DIR/$bak" >/dev/null
    info "FORCE_NEW_KEY=1 → previous key backup to: $bak"
    staged_install "$KEY_PATH" "$bak" 600
    recovery_note "old_key=$KEY_PATH backup=$bak"
  fi
  CANON_LEAF_KEY="$KEY_PATH"
  KEY_PATH="$(mktemp "$INT_DIR/private/.replacement.XXXXXX")"
  CSR_PATH="$(mktemp "$INT_DIR/csr/.replacement.XXXXXX")"
  recovery_note "canonical_key=$CANON_LEAF_KEY staged_key=$KEY_PATH staged_csr=$CSR_PATH"

fi

# En mode rotate, le KEY_PATH est déjà suffixé → on génère systématiquement une nouvelle clé si absente
if [[ ! -s "$KEY_PATH" || "${FORCE_NEW_KEY:-0}" == 1 ]]; then
  gen_private_key "$KEY_ALG" "$KEY_SIZE" "$KEY_CURVE" "$KEY_PATH"
  chmod 600 "$KEY_PATH" 2>/dev/null || true
else
  info "Leaf private key already exists: $KEY_PATH (skip)"
  # A verified plan (FORCE_NEW_KEY=1) installs the canonical CSR read-only. It is
  # regenerated for a reused key; retained serial-named copies are not touched.
  if [[ -f "$CSR_PATH" && ! -w "$CSR_PATH" ]]; then chmod 600 "$CSR_PATH"; fi
fi

inspect_private_key_metadata "$KEY_PATH"
[[ "$DETECTED_KEY_ALG" == "$effective_alg" ]] || die "Effective leaf key changed during issuance"
select_leaf_policy "$DETECTED_KEY_ALG"
LEAF_POLICY_SHA256="$("$OPENSSL" dgst -sha256 "$INT_CNF" | awk '{print $NF}')"
policy_archive="$(authority_path "$INT_DIR" "policies/$LEAF_POLICY_SHA256.cnf")"
if [[ -e "$policy_archive" ]]; then
  [[ "$("$OPENSSL" dgst -sha256 "$policy_archive" | awk '{print $NF}')" == "$LEAF_POLICY_SHA256" ]] || die "Policy archive hash mismatch: $policy_archive"
else
  mkdir -p "$(dirname "$policy_archive")"
  install -m 444 "$INT_CNF" "$policy_archive"
fi

# ---- CSR ----
if [[ -n "${CERTNIFY_MIGRATION_SOURCE:-}" ]]; then
  info "Creating CSR with original subject and SANs from $MIGRATION_CERT"
else
  info "Creating CSR for CN='${CN}' (DN: C='${C}' O='${O}' OU='${OU}')…"
fi
if [[ -n "${CERTNIFY_MIGRATION_SOURCE:-}" ]]; then
  migration_request "$KEY_PATH" "$CSR_PATH"
elif [[ "$QUIET_OPENSSL" == "1" ]]; then
  "$OPENSSL" req -utf8 -new -sha256 \
    -config "$REQ_CNF_DN" \
    ${SAN_DNS:+-reqexts certnify_request_san} ${SAN_IP:+-reqexts certnify_request_san} ${SAN_EMAIL:+-reqexts certnify_request_san} ${SAN_URI:+-reqexts certnify_request_san} \
    -key "$KEY_PATH" \
    -out "$CSR_PATH" >/dev/null 2>&1
else
  "$OPENSSL" req -utf8 -new -sha256 \
    -config "$REQ_CNF_DN" \
    ${SAN_DNS:+-reqexts certnify_request_san} ${SAN_IP:+-reqexts certnify_request_san} ${SAN_EMAIL:+-reqexts certnify_request_san} ${SAN_URI:+-reqexts certnify_request_san} \
    -key "$KEY_PATH" \
    -out "$CSR_PATH"
fi

# ---- Make sure next serial won't collide with index.txt ----
ensure_serial_monotonic "$INT_DIR"

# Trace & garde-fou : montrer le next serial et refuser s'il est absurde
_next_hex="$(tr -d '\r\n' < "$INT_DIR/serial" | tr '[:lower:]' '[:upper:]')"
# borne "raisonnable": si > 16 hex digits (~ 64 bits) on bloque (ça protège des nexts farfelus type ECE1000F venu d'ailleurs)
if [[ ! "$_next_hex" =~ ^[0-9A-F]{1,16}$ ]]; then
  die "Next serial in '$INT_DIR/serial' looks invalid: '$_next_hex' (expected 1..16 hex digits). Fix the file then retry."
fi
info "Next leaf serial (preview): ${_next_hex}"
unset _next_hex

# Admit every future installation/guard path before the signing backend can
# consume a serial. The workspace lock keeps the predicted serial stable.
mkdir -p "$INT_DIR/issuers"
PLAN_SERIAL="$(cat "$INT_DIR/serial" | tr '[:lower:]' '[:upper:]')"
# OpenSSL renders serials with an even number of digits, without redundant zeros.
while [[ "${#PLAN_SERIAL}" -gt 1 && "$PLAN_SERIAL" == 0* ]]; do PLAN_SERIAL="${PLAN_SERIAL#0}"; done
if (( ${#PLAN_SERIAL} % 2 )); then PLAN_SERIAL="0$PLAN_SERIAL"; fi
PLAN_KEY="$KEY_PATH"; PLAN_CSR="$CSR_PATH"; PLAN_CRT="$CRT_PATH"
if [[ "$ROTATE_MODE" == 1 || -n "$CANON_LEAF_KEY" ]]; then
  PLAN_KEY="$INT_DIR/private/srl-${PLAN_SERIAL}-${ARTIFACT_STEM}.key.pem"
  PLAN_CSR="$INT_DIR/csr/srl-${PLAN_SERIAL}-${ARTIFACT_STEM}.csr.pem"
  PLAN_CRT="$INT_DIR/certs/srl-${PLAN_SERIAL}-${ARTIFACT_STEM}.cert.pem"
elif [[ -e "$PLAN_CRT" ]]; then
  PLAN_CRT="$INT_DIR/certs/srl-${PLAN_SERIAL}-${ARTIFACT_STEM}.cert.pem"
fi
PLAN_CHAIN="${PLAN_CRT%.cert.pem}.fullchain.cert.pem"
for output in "$PLAN_KEY" "$PLAN_CSR" "$PLAN_CRT" "$PLAN_CHAIN" \
  "$KEY_PATH" "$CSR_PATH" "$INT_DIR/index.txt" "$INT_DIR/serial" "$INT_CNF" \
  "$INT_DIR/newcerts/$PLAN_SERIAL.pem" "$INT_DIR/issuers/$PLAN_SERIAL" \
  "$INT_DIR/issuers/$PLAN_SERIAL.policy" "$INT_DIR/certs/ca.cert.pem" \
  "$ROOT_DIR/root/certs/ca.cert.pem" "$ROOT_DIR/root/index.txt"; do
  recovery_relative "$output" >/dev/null
  [[ ! -d "$output" ]] || die "Recovery destination is a directory: $output"
done
for output in "$PLAN_CRT" "$PLAN_CHAIN"; do
  [[ ! -e "$output" && ! -L "$output" ]] || die "Certificate destination already exists: $output"
done
if [[ "$PLAN_KEY" != "$KEY_PATH" ]]; then
  for output in "$PLAN_KEY" "$PLAN_CSR"; do
    [[ ! -e "$output" && ! -L "$output" ]] || die "Key/CSR destination already exists: $output"
  done
fi
if [[ -n "$CANON_LEAF_KEY" ]]; then
  for output in "$CANON_LEAF_KEY" "$INT_DIR/csr/${ARTIFACT_STEM}.csr.pem" \
    "$INT_DIR/certs/${ARTIFACT_STEM}.cert.pem" "$INT_DIR/certs/${ARTIFACT_STEM}.fullchain.cert.pem"; do
    recovery_relative "$output" >/dev/null
    [[ ! -d "$output" ]] || die "Recovery destination is a directory: $output"
  done
fi

# ---- Sign with intermediate into a temp file ----
TMPCRT="$(mktemp "$INT_DIR/certs/.tmp.XXXXXX")"
recovery_signing "$INT_DIR" "$TMPCRT"
info "Signing leaf via intermediate '$INT_DIR' for ${DAYS} days (extensions: ${EXT_SECTION})…"
if [[ "$QUIET_OPENSSL" == "1" ]]; then
  "$OPENSSL" ca -batch ${MIGRATION_CA_ARGS[@]+"${MIGRATION_CA_ARGS[@]}"} \
    -config "$INT_CNF" \
    -extensions "$EXT_SECTION" \
    -startdate "$ISSUE_NOT_BEFORE" -enddate "$ISSUE_NOT_AFTER" -notext -md sha256 \
    -in "$CSR_PATH" \
    -out "$TMPCRT" >/dev/null 2>&1
else
  "$OPENSSL" ca -batch ${MIGRATION_CA_ARGS[@]+"${MIGRATION_CA_ARGS[@]}"} \
    -config "$INT_CNF" \
    -extensions "$EXT_SECTION" \
    -startdate "$ISSUE_NOT_BEFORE" -enddate "$ISSUE_NOT_AFTER" -notext -md sha256 \
    -in "$CSR_PATH" \
    -out "$TMPCRT"
fi

# Verify the signed result as well; a mismatch retains the recovery fence.
assert_certificate_issuance_kind "$TMPCRT" "$INT_DIR"

# ---- Read actual serial and fix INTERMEDIATE index.txt filename=unknown ----
SERIAL_HEX_ACTUAL="$("$OPENSSL" x509 -in "$TMPCRT" -noout -serial 2>/dev/null | sed 's/^serial=//I' || true)"
if [[ -z "$SERIAL_HEX_ACTUAL" ]]; then
  SERIAL_HEX_ACTUAL="$(openssl_serial "$TMPCRT" || true)"
fi
INT_INDEX="$INT_DIR/index.txt"
if [[ -z "$SERIAL_HEX_ACTUAL" && -f "$INT_INDEX" ]]; then
  SERIAL_HEX_ACTUAL="$(awk '/^V\t/ {s=$4} END{print s}' "$INT_INDEX")"
fi
SERIAL_HEX_ACTUAL="$(printf '%s' "${SERIAL_HEX_ACTUAL:-}" | tr -d '\r\n' | tr '[:lower:]' '[:upper:]')"

if [[ -n "$SERIAL_HEX_ACTUAL" && -f "$INT_INDEX" ]]; then
  index_set_filename_for_valid "$INT_INDEX" "$SERIAL_HEX_ACTUAL" || true
  awk -v s="$SERIAL_HEX_ACTUAL" 'BEGIN{FS=OFS="\t"} { if ($1=="V" && $4==s && $5=="unknown") $5=sprintf("newcerts/%s.pem", s); print }' \
    "$INT_INDEX" > "$INT_INDEX.tmp" && mv "$INT_INDEX.tmp" "$INT_INDEX"
fi

recovery_phase "issuance-committed serial=$SERIAL_HEX_ACTUAL"
if [[ -n "${CERTNIFY_MIGRATION_SOURCE:-}" ]]; then
  migration_compare "$MIGRATION_CERT" "$TMPCRT"
fi
actual_sans="$(san_names certificate "$TMPCRT")" || die "Cannot decode issued SANs; issuance committed, review required"
[[ "$actual_sans" == "$EXPECTED_SANS" ]] || die "Issued SANs differ from the effective request; issuance committed, certificate not installed"
bind_leaf "$INT_DIR" "$TMPCRT" "$CURRENT_ISSUER_ID"
policy_record="$(authority_path "$INT_DIR" "issuers/$SERIAL_HEX_ACTUAL.policy")"
[[ ! -e "$policy_record" ]] || die "Existing leaf policy record: $policy_record"
policy_tmp="$(mktemp "$INT_DIR/issuers/.policy.XXXXXX")"
printf 'SCHEMA=1\nPOLICY_SHA256=%s\nEXT_SECTION=%s\nALG=%s\n' "$LEAF_POLICY_SHA256" "$EXT_SECTION" "$DETECTED_KEY_ALG" > "$policy_tmp"
staged_install "$policy_tmp" "$policy_record"
rm -f "$policy_tmp"

# Verify the signed artifact before publishing any deployment path. A sealed
# installation plan can then be resumed without invoking the signing backend.
check_pair "$TMPCRT" "$KEY_PATH"
[[ "$(certificate_id "$TMPCRT")" == "$(certificate_id "$INT_DIR/newcerts/$SERIAL_HEX_ACTUAL.pem")" ]] \
  || die "Issued certificate differs from retained history; manual review required"
"$OPENSSL" verify -auth_level 2 -untrusted "$INT_DIR/certs/ca.cert.pem" \
  -CAfile "$ROOT_DIR/root/certs/ca.cert.pem" "$TMPCRT" >/dev/null \
  || die "Issued leaf chain verification failed; manual review required"

OLD_KEY_PATH="$KEY_PATH"
OLD_CSR_PATH="$CSR_PATH"
if [[ "$ROTATE_MODE" == 1 || -n "$CANON_LEAF_KEY" ]]; then
  KEY_PATH="$INT_DIR/private/srl-${SERIAL_HEX_ACTUAL}-${ARTIFACT_STEM}.key.pem"
  CSR_PATH="$INT_DIR/csr/srl-${SERIAL_HEX_ACTUAL}-${ARTIFACT_STEM}.csr.pem"
  CRT_PATH="$INT_DIR/certs/srl-${SERIAL_HEX_ACTUAL}-${ARTIFACT_STEM}.cert.pem"
elif [[ -e "$CRT_PATH" ]]; then
  CRT_PATH="$INT_DIR/certs/srl-${SERIAL_HEX_ACTUAL}-${ARTIFACT_STEM}.cert.pem"
fi
CHAIN_PATH="${CRT_PATH%.cert.pem}.fullchain.cert.pem"
for output in "$CRT_PATH" "$CHAIN_PATH"; do
  authority_path "$INT_DIR" "$ROOT_DIR/$output" >/dev/null
  [[ ! -e "$output" && ! -L "$output" ]] || die "Certificate destination already exists: $output"
done
chain_tmp="$(mktemp "$INT_DIR/certs/.chain.XXXXXX")"
cat "$TMPCRT" "$INT_DIR/certs/ca.cert.pem" > "$chain_tmp"
recovery_plan_begin
LC_ALL=C "$OPENSSL" x509 -in "$TMPCRT" -noout -enddate | recovery_plan_deadline
for evidence in "$INT_DIR/index.txt" "$INT_DIR/serial" "$INT_DIR/openssl.cnf" \
  "$INT_DIR/newcerts/$SERIAL_HEX_ACTUAL.pem" "$INT_DIR/issuers/$SERIAL_HEX_ACTUAL" \
  "$policy_record" "$INT_DIR/certs/ca.cert.pem" "$ROOT_DIR/root/certs/ca.cert.pem" "$ROOT_DIR/root/index.txt"; do
  recovery_plan_guard "$evidence"
done
if [[ "$KEY_PATH" != "$OLD_KEY_PATH" ]]; then
  for output in "$KEY_PATH" "$CSR_PATH"; do
    authority_path "$INT_DIR" "$ROOT_DIR/$output" >/dev/null
    [[ ! -e "$output" && ! -L "$output" ]] || die "Key/CSR destination already exists: $output"
  done
  recovery_plan_add "$OLD_KEY_PATH" "$KEY_PATH" 600
  recovery_plan_add "$OLD_CSR_PATH" "$CSR_PATH"
else
  recovery_plan_guard "$KEY_PATH"
  recovery_plan_guard "$CSR_PATH"
fi
recovery_plan_add "$TMPCRT" "$CRT_PATH"
recovery_plan_add "$chain_tmp" "$CHAIN_PATH"
if [[ -n "$CANON_LEAF_KEY" ]]; then
  recovery_plan_add "$OLD_KEY_PATH" "$CANON_LEAF_KEY" 600
  recovery_plan_add "$OLD_CSR_PATH" "$INT_DIR/csr/${ARTIFACT_STEM}.csr.pem"
  recovery_plan_add "$TMPCRT" "$INT_DIR/certs/${ARTIFACT_STEM}.cert.pem"
  recovery_plan_add "$chain_tmp" "$INT_DIR/certs/${ARTIFACT_STEM}.fullchain.cert.pem"
fi
# Temporary keys/CSRs are retained in the private completion journal before removal.
if [[ "$KEY_PATH" != "$OLD_KEY_PATH" ]]; then
  recovery_plan_add "" "$OLD_KEY_PATH" 600 D
  recovery_plan_add "" "$OLD_CSR_PATH" 444 D
fi
recovery_plan_seal
recovery_resume
rm -f "$TMPCRT" "$chain_tmp"
info "Leaf certificate ready: $CRT_PATH"
info "Full chain ready: $CHAIN_PATH"
recovery_complete
