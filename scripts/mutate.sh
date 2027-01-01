#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Plant one bug at a time and require the tests to catch it. Run from the
# repo root. Mutants build without proofs, for speed; a test failure is what
# counts. Exits nonzero if any mutant survives or cannot be applied. JOBS
# mutants run at once, 4 by default, each in its own folder. PART=2/3 plants
# only the second third of them, so that machines can share the work.
cd "$(dirname "$0")/.."
base="../.rattle-crypto-mutant"
JOBS="${JOBS:-4}"
PART="${PART:-1/1}"
DC="--disk_cache=$HOME/.cache/bazel-disk"

# Each mutant: file, exact text, replacement, name. Fields are separated by
# " @@ ". "\n" in the text means a newline. The text must occur exactly once.
mutants=(
  'sha256.rt @@ 0x428a2f98, 0x71374491 @@ 0x428a2f99, 0x71374491 @@ round constant K[0]'
  'sha256.rt @@ 0x748f82ee, 0x78a5636f @@ 0x748f82ee, 0x78a5636e @@ round constant K[57]'
  'sha256.rt @@ 0x1f83d9ab, 0x5be0cd19, @@ 0x1f83d9ab, 0x5be0cd18, @@ initial hash H7'
  'sha256.rt @@ w[index - 15].rotate_right(7) @@ w[index - 15].rotate_right(8) @@ schedule sigma0 rotation'
  'sha256.rt @@ (w[index - 2] >> 10) @@ (w[index - 2] >> 11) @@ schedule sigma1 shift'
  'sha256.rt @@ .wrapping_add(w[index - 7]) @@ .wrapping_add(w[index - 6]) @@ schedule tap'
  'sha256.rt @@ e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25) @@ e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(24) @@ big sigma1'
  'sha256.rt @@ a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22) @@ a.rotate_right(2) ^ a.rotate_right(12) ^ a.rotate_right(22) @@ big sigma0'
  'sha256.rt @@ (e & f) ^ (!e & g) @@ (e & f) ^ (e & g) @@ choice function'
  'sha256.rt @@ (a & b) ^ (a & c) ^ (b & c) @@ (a & b) ^ (a & c) @@ majority function'
  'sha256.rt @@ self.buffered >= BLOCK_LEN - 8 @@ self.buffered > BLOCK_LEN - 8 @@ padding boundary'
  'sha256.rt @@ *slot = 0x80; @@ *slot = 0x01; @@ padding bit'
  'sha256.rt @@ .wrapping_mul(8); @@ .wrapping_mul(1); @@ length in bits'
  'sha256.rt @@ self.blocks = self.blocks.wrapping_add(1);\n            self.buffered = 0; @@ self.buffered = 0; @@ block count after a buffered block'
  'sha256.rt @@ self.blocks = self.blocks.wrapping_add(1);\n        }\n        self.fill(end); @@ }\n        self.fill(end); @@ block count for direct blocks'
  'sha256.rt @@ self.buffer.iter_mut().skip(self.buffered) @@ self.buffer.iter_mut() @@ buffer fill'
  'sha256.rt @@ state[7] = state[7].wrapping_add(h); @@ state[7] = h; @@ feed-forward'
  'hmac.rt @@ const IPAD: u8 = 0x36; @@ const IPAD: u8 = 0x37; @@ inner pad'
  'hmac.rt @@ const OPAD: u8 = 0x5c; @@ const OPAD: u8 = 0x5d; @@ outer pad'
  'hmac.rt @@ if key.len() > BLOCK_LEN { @@ if key.len() >= BLOCK_LEN { @@ long key threshold'
  'hmac.rt @@ let ok = ct_eq(&mac, tag); @@ let ok = ct_eq(&mac[..tag.len().min(DIGEST_LEN)], tag); @@ verify accepts a prefix'
  'pbkdf2.rt @@ index = index.wrapping_add(1); @@ index = index.wrapping_add(2); @@ block index'
  'pbkdf2.rt @@ for _ in 1..rounds { @@ for _ in 2..rounds { @@ round count'
  'pbkdf2.rt @@ t[byte] ^= u[byte]; @@ t[byte] = u[byte]; @@ xor of rounds'
  'pbkdf2.rt @@ if rounds == 0 { @@ if rounds == 7 { @@ zero rounds guard'
  'pbkdf2.rt @@ if out.is_empty() || @@ if @@ empty output guard'
  'ct.rt @@ for index in 0..left.len() { @@ for index in 1..left.len() { @@ compare skips the first byte'
  'ct.rt @@ diff = black_box(diff | (left[index] ^ right[index])); @@ diff = black_box(diff & (left[index] ^ right[index])); @@ compare accumulator'
  'ct.rt @@ if left.len() != right.len() { @@ if left.len() < right.len() { @@ compare length check'
  'keccak.rt @@ 0x0000000000000001, 0x0000000000008082 @@ 0x0000000000000003, 0x0000000000008082 @@ keccak round constant RC[0]'
  'keccak.rt @@ 0x0000000080000001, 0x8000000080008008, @@ 0x0000000080000001, 0x8000000080008009, @@ keccak round constant RC[23]'
  'keccak.rt @@ [1, 3, 6, 10, @@ [1, 3, 7, 10, @@ keccak rho offset'
  'keccak.rt @@ 21, 24, 4, 15, @@ 24, 21, 4, 15, @@ keccak pi order'
  'keccak.rt @@ parity[(x + 4) % 5] ^ parity[(x + 1) % 5].rotate_left(1) @@ parity[(x + 4) % 5] ^ parity[(x + 1) % 5] @@ keccak theta rotation'
  'keccak.rt @@ lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20] @@ lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] @@ keccak theta parity'
  'keccak.rt @@ let mut carried = lanes[1]; @@ let mut carried = lanes[2]; @@ keccak pi start'
  'keccak.rt @@ row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]) @@ row[x] ^ (row[(x + 1) % 5] & row[(x + 2) % 5]) @@ keccak chi not'
  'keccak.rt @@ lanes[0] ^= RC[round]; @@ lanes[1] ^= RC[round]; @@ keccak iota lane'
  'keccak.rt @@ for round in 0..24 { @@ for round in 0..23 { @@ keccak round count'
  'keccak.rt @@ const RATE: usize = 136; @@ const RATE: usize = 144; @@ keccak rate'
  'keccak.rt @@ const KECCAK_PAD: u8 = 0x01; @@ const KECCAK_PAD: u8 = 0x06; @@ keccak pad byte'
  'keccak.rt @@ block[RATE - 1] ^= 0x80; @@ block[RATE - 1] = 0x80; @@ keccak final pad bit shares a byte'
  'keccak.rt @@ block.get_mut(self.buffered) @@ block.get_mut(0) @@ keccak pad position'
  'keccak.rt @@ self.buffer.iter_mut().skip(self.buffered) @@ self.buffer.iter_mut() @@ keccak buffer fill'
  'keccak.rt @@ .copy_from_slice(&self.lanes[index].to_le_bytes()); @@ .copy_from_slice(&self.lanes[index].to_be_bytes()); @@ keccak output byte order'
  'keccak.rt @@ *lane ^= u64::from_le_bytes([ @@ *lane ^= u64::from_be_bytes([ @@ keccak input byte order'
  'wipe.rt @@ lanes.fill(0); @@ lanes.fill(1); @@ wipe lanes'
  'wipe.rt @@ bytes.fill(0); @@ bytes.fill(1); @@ wipe bytes'
  'wipe.rt @@ words.fill(0); @@ words.fill(1); @@ wipe words'
  'sha384.rt @@ 0x428a2f98d728ae22, @@ 0x428a2f98d728ae23, @@ sha384 round constant K[0]'
  'sha384.rt @@ 0xcbbb9d5dc1059ed8, @@ 0xcbbb9d5dc1059ed9, @@ sha384 initial state'
  'sha384.rt @@ a.rotate_right(1) ^ @@ a.rotate_right(2) ^ @@ sha384 schedule sigma0'
  'sha384.rt @@ (b >> 6) @@ (b >> 7) @@ sha384 schedule sigma1'
  'sha384.rt @@ e.rotate_right(41) @@ e.rotate_right(42) @@ sha384 big sigma1'
  'sha384.rt @@ a.rotate_right(39) @@ a.rotate_right(38) @@ sha384 big sigma0'
  'sha384.rt @@ rest.len() < BLOCK - 16 @@ rest.len() <= BLOCK - 16 @@ sha384 padding boundary'
  'sha384.rt @@ *slot = 0x80; @@ *slot = 0x01; @@ sha384 padding bit'
  'sha384.rt @@ .wrapping_mul(8); @@ .wrapping_mul(1); @@ sha384 length in bits'
  'modular.rt @@ select(mask(borrow & (extra ^ 1)), a, &less) @@ select(mask(borrow), a, &less) @@ reduce ignores the carry'
  'modular.rt @@ ((any | any.wrapping_neg()) >> 63) ^ 1 @@ (any >> 63) ^ 1 @@ zero test'
  'modular.rt @@ borrow = u64::from(under) | u64::from(again); @@ borrow = u64::from(under); @@ subtract borrow chain'
  'modular.rt @@ self.m[index] & back @@ self.m[index] @@ sub adds the modulus back always'
  'modular.rt @@ t[4] = t[5].wrapping_add(high(sum)); @@ t[4] = high(sum); @@ montgomery top carry'
  'modular.rt @@ for index in (0..256usize).rev() { @@ for index in (0..255usize).rev() { @@ power skips the top bit'
  'secp256k1.rt @@ subtract(&other, &s) @@ subtract(&s, &other) @@ which s is low'
  'secp256k1.rt @@ [0x59f2815b16f81798, @@ [0x59f2815b16f81799, @@ generator x'
  'secp256k1.rt @@ f.add(&triple(&six), &three) @@ triple(&six) @@ curve constant'
  'secp256k1.rt @@ if below == 1 && is_zero(&value) == 0 @@ if below == 1 @@ scalar accepts zero'
  'secp256k1.rt @@ if below == 1 && is_zero(&value) == 0 @@ if is_zero(&value) == 0 @@ scalar accepts the order'
  'secp256k1.rt @@ if is_equal(&FIELD.mul(&root, &root), &square) == 0 { @@ if is_zero(&square) == 1 { @@ x off the curve'
  'secp256k1.rt @@ (FIELD.leave(&root)[0] & 1) ^ u64::from(odd) @@ (FIELD.leave(&root)[0] & 1) @@ recovery bit ignored'
  'secp256k1.rt @@ ORDER.leave(&ORDER.neg(&ORDER.mul(&z, &inverse))) @@ ORDER.leave(&ORDER.mul(&z, &inverse)) @@ recovery hash sign'
  'secp256k1.rt @@ select(mask(low), &other, &s) @@ s @@ high s'
  'secp256k1.rt @@ odd: (y[0] ^ low) & 1 == 1 @@ odd: y[0] & 1 == 1 @@ odd bit after negating s'
  'secp256k1.rt @@ value: [1; 32] @@ value: [0; 32] @@ rfc6979 starting value'
  'secp256k1.rt @@ nonces.mix(1, &seed); @@ nonces.mix(0, &seed); @@ rfc6979 second step'
  'secp256k1.rt @@ &ORDER.leave(&z)); @@ &from_bytes(hash)); @@ rfc6979 hash is reduced'
  'p256.rt @@ const GX: Limbs = [0xf4a13945d898c296, @@ const GX: Limbs = [0xf4a13945d898c297, @@ p256 generator x'
  'p256.rt @@ const B: Limbs = [0x3bce3c3e27d2604b, @@ const B: Limbs = [0x3bce3c3e27d2604c, @@ p256 curve constant'
  'p256.rt @@ if is_equal(&f.mul(&y, &y), &right) == 0 { @@ if is_zero(&right) == 1 { @@ p256 key off the curve'
  'p256.rt @@ if !below(&x, &FIELD) || !below(&y, &FIELD) { @@ if !below(&y, &FIELD) { @@ p256 key x out of range'
  'p256.rt @@ if below(&value, &ORDER) { @@ if value != ZERO { @@ p256 number above the order'
  'p256.rt @@ if *rest.first()? < 0x80 { @@ if rest.is_empty() { @@ p256 padded integer'
  'p256.rt @@ [first, ..] if *first < 0x80 => bytes, @@ [_, ..] => bytes, @@ p256 negative integer'
  'p256.rt @@ let (body, rest) = element(signature, 0x30)?;\n    if !rest.is_empty() { @@ let (body, rest) = element(signature, 0x30)?;\n    if rest.len() > 9000 { @@ p256 bytes after the signature'
  'p256.rt @@ let (s, rest) = element(rest, 0x02)?;\n    if !rest.is_empty() { @@ let (s, rest) = element(rest, 0x02)?;\n    if rest.len() > 9000 { @@ p256 bytes inside the sequence'
  'p256.rt @@ if head[0] != tag || head[1] >= 0x80 { @@ if head[1] >= 0x80 { @@ p256 der tag'
  'p256.rt @@ is_equal(&ORDER.reduce(&x, 0), &r) == 1 @@ is_equal(&x, &r) == 1 @@ p256 x above the order'
  'p256.rt @@ let u1 = ORDER.leave(&ORDER.mul(&z, &inverse)); @@ let u1 = ORDER.leave(&inverse); @@ p256 hash ignored'
  'p256.rt @@ (true, true) => out = out.add(&both), @@ (true, true) => out = out.add(p), @@ p256 shared bit'
)

# Every mutant belongs to exactly one part.
picked=()
for ((at = ${PART%/*} - 1; at < ${#mutants[@]}; at += ${PART#*/})); do
  picked+=("${mutants[$at]}")
done
mutants=("${picked[@]}")

# try_mutant FOLDER MUTANT: print one result line.
try_mutant() {
  local work="$1" m="$2" name
  name="${m##* @@ }"
  rm -rf "$work" && mkdir "$work"
  cp -r BUILD.bazel MODULE.bazel .bazelrc .bazelversion specs src "$work"/
  if ! python3 -I - "$work/src" "$m" <<'PY'
import sys
from pathlib import Path
file, old, new, _ = sys.argv[2].split(" @@ ")
old, new = old.replace("\\n", "\n"), new.replace("\\n", "\n")
p = Path(sys.argv[1]) / file
text = p.read_text()
if text.count(old) != 1:
    sys.exit("found %d times" % text.count(old))
p.write_text(text.replace(old, new))
PY
  then
    echo "NOT APPLIED  $name"
    return
  fi
  sed -i '/^ *proved = False,$/d; s/^\(rattle_library\|rattle_test\)(/\1(\n    proved = False,/' "$work/BUILD.bazel"
  if (cd "$work" && timeout 900 bazel test //:crypto_test $DC --test_output=errors > "$work.log" 2>&1); then
    echo "SURVIVED     $name"
  elif grep -q "FAILED in" "$work.log"; then
    echo "caught       $name"
  else
    echo "BUILD ERROR  $name"
    grep -m3 "^error" "$work.log"
  fi
}

results=$(mktemp)
for ((job = 0; job < JOBS; job++)); do
  (
    for ((at = job; at < ${#mutants[@]}; at += JOBS)); do
      try_mutant "$base-$job" "${mutants[$at]}" | tee -a "$results"
    done
    (cd "$base-$job" 2> /dev/null && bazel shutdown > /dev/null 2>&1)
    rm -rf "$base-$job" "$base-$job.log"
  ) &
done
wait
pass=$(grep -c "^caught " "$results")
rm -f "$results"
echo "caught $pass of ${#mutants[@]}"
[ "$pass" -eq "${#mutants[@]}" ]
