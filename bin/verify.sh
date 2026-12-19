#!/usr/bin/env bash
#
# Certnify — PKI Toolkit © 2025 Bruno Goirand
# Licensed under MIT (SPDX-License-Identifier: MIT)
# Part of the Certnify PKI Toolkit — https://github.com/brunogoirand/certnify
#

# verify.sh — Vérification d'un certificat leaf émis par un intermédiaire
# FILE: authority-relative, matching workspace-relative, or contained absolute path.
#
# Usage :
#   KIND=web FILE=certs/app.example.com.cert.pem VERIFY_CRL=1 VERIFY_MODE=info bin/verify.sh
#   # ou par CN (sans FILE) :
#   INT_DIR="intm-web-ca" CN="app.example.com" VERIFY_MODE=normal bin/verify.sh
#
# Notes :
# - Selection priority: INT_DIR > KIND; INT_DIR is a workspace path (e.g. intm-web-ca, pki-data/issuing)
# - Vérif : root en -CAfile (ancre) + intermédiaire en -untrusted (chaîne)
# - VERIFY_CRL=1 requires valid issuer and root CRLs with full-chain coverage
# - VERIFY_MODE = normal | tolerate_revoked | info | strict
# - VERIFY_DNS / VERIFY_IP / VERIFY_EMAIL / VERIFY_URI / VERIFY_SUBJECT: one expected identity
# - VERIFY_ATTIME: nonnegative Unix seconds, used for certificates and CRLs
# - VERIFY_PURPOSE: explicit OpenSSL application purpose

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
# shellcheck source=bin/pki-env.sh
source "${SCRIPT_DIR}/pki-env.sh"
[[ -z "${CHAIN:-}" ]] || die "CHAIN override is unsupported; select INT_DIR/KIND to use the bound issuer and workspace root"
pki_begin read

OPENSSL="${OPENSSL:-openssl}"

# ---------------------------
# Helpers
# ---------------------------



safe() {
  # Sanitize légère si besoin ailleurs (pas utilisée pour la résolution désormais)
  local s="$1"
  s="${s//[^A-Za-z0-9._-]/_}"
  while [[ "$s" == *"__"* ]]; do s="${s//__/_}"; done
  s="${s##_}"; s="${s%%_}"
  echo "$s"
}

# ---------------------------
# Sélection intermédiaire (INT_DIR > KIND) + sanity checks
# ---------------------------

CA_DIR=""
if [[ -n "${INT_DIR:-}" ]]; then
  CA_DIR="$(normalize_int_dir "$INT_DIR")"
elif [[ -n "${KIND:-}" ]]; then
  CA_DIR="intm-${KIND}-ca"
fi

CA_DIR="$(resolve_authority "$CA_DIR")"
check_config "$CA_DIR"
check_config root
[[ -n "${CA_DIR:-}" ]] || die "Spécifie INT_DIR=... ou KIND=... pour cibler l'intermédiaire."
[[ -d "$ROOT_DIR/$CA_DIR" ]] || die "Intermédiaire introuvable: '$ROOT_DIR/$CA_DIR' (génère-le d'abord)."
[[ -f "$ROOT_DIR/$CA_DIR/openssl.cnf" ]] || die "Fichier manquant: '$ROOT_DIR/$CA_DIR/openssl.cnf'."

# ---------------------------
# Entrées & défauts
# ---------------------------

CN="${CN:-}"                          # ex: CN=app.example.com (optionnel si FILE est fourni)
FILE="${FILE:-}"                      # ex: FILE=certs/app.example.com.cert.pem
VERIFY_CRL="${VERIFY_CRL:-0}"         # 1 pour activer la vérif CRL
VERIFY_MODE="${VERIFY_MODE:-normal}"  # normal | tolerate_revoked | info | strict
identity_count=0
identity_type=''
identity_value=''
for identity_type_candidate in DNS IP EMAIL URI; do
  variable="VERIFY_$identity_type_candidate"
  value="${!variable-}"
  [[ -n "$value" ]] || continue
  [[ "$value" != *,* && "$value" != *'*'* ]] || die "$variable expects one literal identity"
  normalized="$(PKI_SAN_TYPE="$identity_type_candidate" PKI_SAN_VALUES="$value" LC_ALL=C awk -f "$CERTNIFY_SOURCE_DIR/bin/pki-san.awk")"
  [[ "$normalized" == "$value" ]] || die "$variable must be a single normalized identity"
  identity_count=$((identity_count+1)); identity_type="$identity_type_candidate"; identity_value="$value"
done
if [[ -n "${VERIFY_SUBJECT:-}" ]]; then
  [[ "$VERIFY_SUBJECT" != *$'\n'* && "$VERIFY_SUBJECT" != *$'\r'* ]] || die "VERIFY_SUBJECT must be one RFC2253 subject"
  identity_count=$((identity_count+1)); identity_type=SUBJECT; identity_value="$VERIFY_SUBJECT"
fi
(( identity_count <= 1 )) || die "Specify only one of VERIFY_DNS, VERIFY_IP, VERIFY_EMAIL, VERIFY_URI or VERIFY_SUBJECT"
verification_time=''
if [[ -n "${VERIFY_ATTIME:-}" ]]; then
  [[ "$VERIFY_ATTIME" =~ ^(0|[1-9][0-9]{0,11})$ ]] || die "VERIFY_ATTIME expects nonnegative Unix seconds (at most 12 digits)"
  verification_time="$(PKI_TIME_MODE=encode PKI_TIME_VALUE="$VERIFY_ATTIME" LC_ALL=C awk -f "$CERTNIFY_SOURCE_DIR/bin/pki-time.awk")" || die "Cannot convert VERIFY_ATTIME"
  verification_time="${verification_time%Z}"
fi
case "${VERIFY_PURPOSE:-}" in
  ''|sslclient|sslserver|nssslserver|smimesign|smimeencrypt|crlsign|any|ocsphelper|timestampsign|codesign) ;;
  *) die "Unsupported VERIFY_PURPOSE: $VERIFY_PURPOSE" ;;
esac
if [[ "$VERIFY_MODE" == strict ]]; then
  [[ "$identity_count" == 1 && -n "${VERIFY_PURPOSE:-}" && "$VERIFY_PURPOSE" != any ]] || die "VERIFY_MODE=strict requires one expected identity and a specific VERIFY_PURPOSE"
  VERIFY_CRL=1
  info "Strict verification: full-chain CRLs, expected identity and application purpose required"
fi

info "Using intermediate: ${CA_DIR}"
assert_intermediate_ready
cd "$ROOT_DIR/$CA_DIR"

# ---------------------------
# Résolution du fichier certificat — règle UNIQUE
# ---------------------------

if [[ -z "$FILE" ]]; then
  [[ -n "$CN" ]] || die "Specify either FILE=certs/<CN>.cert.pem or CN=<common-name>"
  serial="$(pki_records revoke index.txt)" || exit 1
  FILE="newcerts/$serial.pem"
  if [[ ! -f "$FILE" ]]; then
    FILE="certs/$(leaf_stem "$CN").cert.pem"
    [[ -f "$FILE" && "$(openssl_serial "$FILE")" == "$serial" ]] || die "Missing selected certificate history; use explicit FILE for import"
  fi
fi
FILE="$(resolve_leaf_file "$CA_DIR" "$FILE")"
[[ -f "$FILE" ]] || die "Certificate not found: $FILE (expected canonical path certs/<CN>.cert.pem)"

# ---------------------------
# Chaîne de confiance : root (ancre) + intermédiaire (untrusted)
# ---------------------------

FILE="$(authority_path "$CA_DIR" "$FILE")"
resolve_leaf_issuer "$CA_DIR" "$FILE"
ROOT_CRT="$ROOT_DIR/root/certs/ca.cert.pem"
INT_CRT="$ISSUER_CERT"
[[ -f "$ROOT_CRT" ]] || die "Root CA introuvable: $ROOT_CRT"
[[ -f "$INT_CRT"  ]] || die "Intermediate CA introuvable: $INT_CRT"

# ---------------------------
# Construction des arguments openssl verify
# ---------------------------

case "$VERIFY_MODE" in normal|tolerate_revoked|info|strict) ;; *) die "Unknown VERIFY_MODE: $VERIFY_MODE" ;; esac
[[ "$VERIFY_CRL" == 0 || "$VERIFY_CRL" == 1 ]] || die "VERIFY_CRL must be 0 or 1"
args=( -auth_level 2 -CAfile "$ROOT_CRT" -no-CApath -untrusted "$INT_CRT" )
[[ -z "${VERIFY_ATTIME:-}" ]] || args+=(-attime "$VERIFY_ATTIME")
[[ -z "${VERIFY_PURPOSE:-}" ]] || args+=(-purpose "$VERIFY_PURPOSE")
case "$identity_type" in
  DNS) args+=(-verify_hostname "$identity_value") ;;
  IP) args+=(-verify_ip "$identity_value") ;;
  EMAIL) args+=(-verify_email "$identity_value") ;;
esac
case "$identity_type" in
  URI)
    decoded_sans="$(san_names certificate "$FILE")" || die "Cannot decode certificate SANs"
    printf '%s\n' "$decoded_sans" | PKI_EXPECTED_URI="$identity_value" awk '
      $0 == "URI:" ENVIRON["PKI_EXPECTED_URI"] {found=1}
      END {exit !found}
    ' || die "Certificate URI identity mismatch"
    ;;
  SUBJECT)
    decoded_subject="$("$OPENSSL" x509 -in "$FILE" -noout -subject -nameopt RFC2253)" || die "Cannot decode certificate subject"
    [[ "${decoded_subject#subject=}" == "$identity_value" ]] || die "Certificate subject identity mismatch"
    ;;
esac
if [[ "$VERIFY_MODE" == strict ]]; then
  args+=(-x509_strict -check_ss_sig)
fi
if [[ "$VERIFY_MODE" == strict && "$identity_type" != SUBJECT ]]; then
  # Require the requested identity type in SAN; strict mode never relies on CN.
  identity_prefix="$identity_type"; [[ "$identity_type" != EMAIL ]] || identity_prefix=email
  decoded_sans="$(san_names certificate "$FILE")" || die "Cannot decode certificate SANs"
  printf '%s\n' "$decoded_sans" | PKI_EXPECTED_TYPE="$identity_prefix" awk '
    index($0,ENVIRON["PKI_EXPECTED_TYPE"] ":")==1 {found=1}
    END {exit !found}
  ' || die "Strict verification requires a $identity_type SAN"
fi
bundle=""
trap 'rc=$?; [[ -z "$bundle" ]] || rm -f "$bundle"; pki_exit "$rc"' EXIT
if [[ "$VERIFY_CRL" == 1 ]]; then
  int_crl="$ROOT_DIR/$CA_DIR/crl/ca.crl.pem"
  if [[ "$ISSUER_ID" != "$(certificate_id certs/ca.cert.pem)" ]]; then int_crl="$ROOT_DIR/$CA_DIR/generations/$ISSUER_ID/ca.crl.pem"; fi
  int_crl="$(authority_path "$CA_DIR" "$int_crl")"
  root_crl="$ROOT_DIR/root/crl/ca.crl.pem"
  if ! validate_crl "$int_crl" "$INT_CRT" "$verification_time" || ! validate_crl "$root_crl" "$ROOT_CRT" "$verification_time"; then
    info "VERIFY STATUS: ERROR"
    die "Requested CRL coverage unavailable or invalid; both issuer and root CRLs are required"
  fi
  bundle="$(mktemp)"
  cat "$int_crl" "$root_crl" > "$bundle"
fi

# Establish ordinary chain validity independently: a revoked result must not hide
# an unrelated chain failure. Backend exit status is authoritative for success.
info "Verifying: $FILE"
rc=0
verify_out="$(LC_ALL=C "$OPENSSL" verify -verbose "${args[@]}" "$FILE" 2>&1)" || rc=$?
status=ERROR
if [[ "$rc" == 0 ]]; then
  status=OK
  if [[ "$VERIFY_CRL" == 1 ]]; then
    rc=0
    verify_out="$(LC_ALL=C "$OPENSSL" verify -verbose "${args[@]}" -crl_check_all -CRLfile "$bundle" "$FILE" 2>&1)" || rc=$?
    if [[ "$rc" != 0 ]]; then
      status=ERROR
      # Only the anchored numeric OpenSSL diagnostic is eligible for tolerance.
      # Filenames and certificate subject strings are never regex source.
      if printf '%s\n' "$verify_out" | awk '
        /^error [0-9]+ at [0-9]+ depth lookup:/ { if($2==23) revoked++; else other++ }
        END{exit(!(revoked && !other))}
      '; then status=REVOKED; fi
    fi
  fi
fi
printf '%s\n' "$verify_out"
info "Extensions (from X509v3 extensions)"
if ! "$OPENSSL" x509 -noout -text -in "$FILE" | awk 'BEGIN{p=0}/X509v3 extensions:/{p=1}p{print}'; then status=ERROR; fi
info "VERIFY STATUS: $status"
info "Backend exit status: $rc"
# Report requested coverage, not individual successes: verification can stop early.
revocation_scope=not-requested
[[ "$VERIFY_CRL" == 0 ]] || revocation_scope=full-chain-crl
info "VERIFY CHECKS: chain=required revocation=$revocation_scope identity=${identity_type:-not-requested} purpose=${VERIFY_PURPOSE:-not-requested}"
if [[ "$status" == OK ]] && { [[ "$VERIFY_CRL" == 0 || "$identity_count" == 0 || -z "${VERIFY_PURPOSE:-}" || "${VERIFY_PURPOSE:-}" == any ]]; }; then
  info "Verification succeeded for requested checks only; application acceptance requires revocation, expected identity and a specific purpose (VERIFY_MODE=strict)."
fi
case "$VERIFY_MODE" in
  normal|strict) [[ "$status" == OK ]] ;;
  tolerate_revoked) [[ "$status" == OK || "$status" == REVOKED ]] ;;
  info) exit 0 ;;
esac && exit 0
exit 2
