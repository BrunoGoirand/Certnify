# Key-compromise response shared by leaf issuance and intermediate revocation (MIT).
# A compromise concerns a key, not one certificate: compare public keys, never
# names or file locations. Sourced only by pki-env.sh.

is_compromise_reason() {
  case "$1" in keyCompromise|CACompromise|AACompromise) return 0 ;; *) return 1 ;; esac
}

# Refuse an existing leaf key already certified for this CN by a certificate that
# was revoked for compromise. Called before any mutation; CN is the caller's.
refuse_compromised_leaf_key() {
  local base="$1" key="$2" serials serial cert key_id cert_id
  serials="$(pki_records compromised "$base/index.txt")" || die "Cannot read revocation history: $base/index.txt"
  [[ -n "$serials" ]] || return 0
  key_id="$(pubkey_sha256_b64 "$key" key)" || die "Cannot read public key: $key"
  while IFS= read -r serial; do
    cert="$(authority_path "$base" "newcerts/$serial.pem")"
    [[ -f "$cert" ]] && cert_id="$(pubkey_sha256_b64 "$cert" cert)" \
      || die "Cannot compare the existing key with compromised certificate serial=$serial ($cert); set FORCE_NEW_KEY=1 to issue with a new key"
    [[ "$cert_id" != "$key_id" ]] \
      || die "Refusing to reuse $key: certificate serial=$serial with the same key was revoked for compromise. Set FORCE_NEW_KEY=1 to issue with a new key"
  done <<< "$serials"
}

# Resolve an explicit root serial to its retained certificate, only if this
# authority owns it: current certificate, retained generation or legacy archive.
resolve_intermediate_serial() {
  local base="$1" wanted="$2" selected serial cert id candidate
  selected="$(PKI_RECORD_SERIAL="$wanted" pki_records serial-target "$ROOT_DIR/root/index.txt")" || return 1
  [[ -n "$selected" ]] || die "Intermediate not found in root index for SERIAL=$wanted"
  serial="${selected%%$'\x1F'*}"
  cert="$(authority_path root "newcerts/$serial.pem")" || return 1
  [[ -f "$cert" ]] || die "Missing retained intermediate certificate: $cert"
  id="$(certificate_id "$cert")" || return 1
  for candidate in "$ROOT_DIR/$base/certs/ca.cert.pem" "$ROOT_DIR/$base/generations/$id/ca.cert.pem" "$ROOT_DIR/$base"/certs/ca-*.cert.pem; do
    [[ -f "$candidate" ]] || continue
    candidate="$(authority_path "$base" "$candidate")" || return 1
    if [[ "$(certificate_id "$candidate")" == "$id" ]]; then printf '%s\n' "$cert"; return 0; fi
  done
  die "SERIAL=$wanted does not belong to $base"
}

# Select the other unexpired root-issued certificates of the target's key.
# Sets SAME_KEY_SERIALS (to revoke) and SAME_KEY_UNRESOLVED (key not readable).
# An unreadable row must not delay revocation of the known certificates, but the
# caller must finish with a failure: the response is not proven complete.
select_same_key_intermediates() {
  local target="$1" target_serial="$2" rows serial status cert id key_id
  SAME_KEY_SERIALS=""; SAME_KEY_UNRESOLVED=0
  key_id="$(pubkey_sha256_b64 "$target" cert)" || die "Cannot read public key: $target"
  rows="$(pki_records unexpired "$ROOT_DIR/root/index.txt")" || die "Cannot read root index"
  while IFS=$'\x1F' read -r serial status; do
    [[ -n "$serial" && "$serial" != "$target_serial" ]] || continue
    cert="$(authority_path root "newcerts/$serial.pem")"
    if [[ ! -f "$cert" || "$(openssl_serial "$cert" 2>/dev/null || true)" != "$serial" ]] \
      || ! id="$(pubkey_sha256_b64 "$cert" cert 2>/dev/null)"; then
      [[ "$status" == V ]] || continue
      SAME_KEY_UNRESOLVED=$((SAME_KEY_UNRESOLVED + 1))
      echo "[SAME-KEY] serial=$serial status=unresolved; cannot read $cert" >&2
    elif [[ "$id" == "$key_id" ]]; then
      if [[ "$status" == V ]]; then
        SAME_KEY_SERIALS="$SAME_KEY_SERIALS$serial"$'\n'
      else
        warn "Certificate serial=$serial of the compromised key is only suspended (certificateHold); do not release it"
      fi
    fi
  done <<< "$rows"
}

# Process the selection. The caller defines ossl, which honors QUIET_OPENSSL.
# Sets SAME_KEY_FAILED; committed revocations are retained on partial failure.
revoke_same_key_intermediates() {
  local reason="$1" serial status index="$ROOT_DIR/root/index.txt"
  SAME_KEY_FAILED=0
  while IFS= read -r serial; do
    [[ -n "$serial" ]] || continue
    if [[ "${DRY_RUN:-0}" == 1 ]]; then
      echo "[SAME-KEY] serial=$serial status=planned"
      continue
    fi
    if ossl ca -batch -config "$ROOT_DIR/root/openssl.cnf" -revoke "$ROOT_DIR/root/newcerts/$serial.pem" -crl_reason "$reason" \
      && status="$(PKI_ROW_SERIAL="$serial" awk -F '\t' '$4==ENVIRON["PKI_ROW_SERIAL"]{print $1}' "$index")" \
      && [[ "$status" == R ]] && index_set_filename_for_revoked "$index" "$serial"; then
      echo "[SAME-KEY] serial=$serial status=completed"
    else
      SAME_KEY_FAILED=$((SAME_KEY_FAILED + 1))
      echo "[SAME-KEY] serial=$serial status=failed; inspect root index before retry" >&2
    fi
  done <<< "$SAME_KEY_SERIALS"
}

same_key_response_complete() {
  [[ "$((SAME_KEY_FAILED + SAME_KEY_UNRESOLVED))" == 0 ]] \
    || die "Incomplete compromise response: failed=$SAME_KEY_FAILED unresolved=$SAME_KEY_UNRESOLVED other intermediate certificate(s); reconcile them, then repeat the command"
}
