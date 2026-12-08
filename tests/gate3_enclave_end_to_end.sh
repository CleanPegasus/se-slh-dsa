#!/bin/bash
# Gate 3: real Secure Enclave key. Key generation and each signature run in
# separate processes; every signature is checked by slh-dsa and fips205.
set -u
cd "$(dirname "$0")/.."
BIN=.build/release/se-slh-dsa
CHK=crosscheck/target/release/crosscheck
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
KEYDIR=${KEYDIR:-keys}; mkdir -p "$KEYDIR"
fail=0
for P in "$@"; do
  K=$KEYDIR/$P.json
  if [ ! -f "$K" ]; then $BIN keygen --no-touch-id --params "$P" --key "$K" >/dev/null || { echo "keygen failed"; exit 1; }; fi
  PK=$($BIN pubkey --key "$K")
  echo "== $P  public key $PK"
  i=0
  for SIZE in 0 13 4096; do
    i=$((i+1)); M=$W/m$i; S=$W/s$i
    : > "$M"; [ $SIZE -gt 0 ] && head -c $SIZE /dev/urandom > "$M"
    $BIN sign --key "$K" --in "$M" --out "$S" || { fail=1; continue; }
    $CHK verify "$P" "$PK" "$M" "$S" | sed 's/^/   /' ; [ "${PIPESTATUS[0]}" = 0 ] || fail=1
  done
  # deterministic: signing the same message again gives the same bytes
  $BIN sign --key "$K" --in "$W/m2" --out "$W/s2b" 2>/dev/null; cmp -s "$W/s2" "$W/s2b" && echo "   same message signed twice: identical" || { echo "   same message signed twice: DIFFERENT"; fail=1; }
  # hedged: different bytes, still valid
  $BIN sign --key "$K" --in "$W/m2" --out "$W/s2h" --hedged 2>/dev/null
  cmp -s "$W/s2" "$W/s2h" && { echo "   hedged signature: SAME (wrong)"; fail=1; } || echo "   hedged signature: differs from deterministic one"
  $CHK verify "$P" "$PK" "$W/m2" "$W/s2h" >/dev/null && echo "   hedged signature: valid in both verifiers" || { echo "   hedged signature: INVALID"; fail=1; }
  # context string
  $BIN sign --key "$K" --in "$W/m2" --out "$W/s2c" --context 6b757275 2>/dev/null
  $CHK verify "$P" "$PK" "$W/m2" "$W/s2c" 6b757275 >/dev/null && echo "   context signature: valid with the context" || { echo "   context signature: INVALID"; fail=1; }
  $CHK verify "$P" "$PK" "$W/m2" "$W/s2c" >/dev/null && { echo "   context signature: accepted without context (wrong)"; fail=1; } || echo "   context signature: rejected without the context"
  # tampering must be rejected
  $CHK verify "$P" "$PK" "$W/m3" "$W/s2" >/dev/null && { echo "   wrong message: ACCEPTED"; fail=1; } || echo "   wrong message: rejected"
  python3 -I -c 'import sys; b=bytearray(open(sys.argv[1],"rb").read()); b[len(b)//2]^=1; open(sys.argv[2],"wb").write(b)' "$W/s2" "$W/s2t"
  $CHK verify "$P" "$PK" "$W/m2" "$W/s2t" >/dev/null && { echo "   one flipped signature bit: ACCEPTED"; fail=1; } || echo "   one flipped signature bit: rejected"
done
[ $fail = 0 ] && echo "GATE 3: PASS" || echo "GATE 3: FAIL"
exit $fail
