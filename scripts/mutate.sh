#!/bin/bash
# Copyright 2026 James Trefry
# SPDX-License-Identifier: MIT
#
# Plant one bug at a time and require the tests to catch it. Run from the
# repo root. Mutants build without proofs, for speed; a test failure is what
# counts. Exits nonzero if any mutant survives or cannot be applied.
cd "$(dirname "$0")/.."
work="../.rattle-crypto-mutant"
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
  'sha256.rt @@ block[self.buffered] = 0x80 @@ block[self.buffered] = 0x01 @@ padding bit'
  'sha256.rt @@ .wrapping_mul(8); @@ .wrapping_mul(1); @@ length in bits'
  'sha256.rt @@ self.blocks = self.blocks.wrapping_add(1);\n            self.buffered = 0; @@ self.buffered = 0; @@ block count after a buffered block'
  'sha256.rt @@ self.blocks = self.blocks.wrapping_add(1);\n            rest = @@ rest = @@ block count for direct blocks'
  'sha256.rt @@ let take = (BLOCK_LEN - self.buffered).min(rest.len()); @@ let take = (BLOCK_LEN - self.buffered - 1).min(rest.len()); @@ buffer fill'
  'sha256.rt @@ state[7] = state[7].wrapping_add(h); @@ state[7] = h; @@ feed-forward'
  'hmac.rt @@ const IPAD: u8 = 0x36; @@ const IPAD: u8 = 0x37; @@ inner pad'
  'hmac.rt @@ const OPAD: u8 = 0x5c; @@ const OPAD: u8 = 0x5d; @@ outer pad'
  'hmac.rt @@ if key.len() > BLOCK_LEN { @@ if key.len() >= BLOCK_LEN { @@ long key threshold'
  'hmac.rt @@ let ok = ct_eq(&mac, tag); @@ let ok = ct_eq(&mac[..tag.len().min(DIGEST_LEN)], tag); @@ verify accepts a prefix'
  'pbkdf2.rt @@ index += 1; @@ index += 2; @@ block index'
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
  'keccak.rt @@ block[self.buffered] ^= self.pad; @@ block[0] ^= self.pad; @@ keccak pad position'
  'keccak.rt @@ let take = (RATE - self.buffered).min(rest.len()); @@ let take = (RATE - self.buffered - 1).min(rest.len()); @@ keccak buffer fill'
  'keccak.rt @@ .copy_from_slice(&self.lanes[index].to_le_bytes()); @@ .copy_from_slice(&self.lanes[index].to_be_bytes()); @@ keccak output byte order'
  'keccak.rt @@ lanes[index] ^= u64::from_le_bytes([ @@ lanes[index] ^= u64::from_be_bytes([ @@ keccak input byte order'
  'wipe.rt @@ *lane = 0; @@ *lane = *lane; @@ wipe lanes'
  'wipe.rt @@ *byte = 0; @@ *byte = *byte; @@ wipe bytes'
  'wipe.rt @@ *word = 0; @@ *word = *word; @@ wipe words'
)

pass=0
fail=0
for m in "${mutants[@]}"; do
  name="${m##* @@ }"
  rm -rf "$work" && mkdir "$work"
  cp -r BUILD.bazel MODULE.bazel .bazelrc .bazelversion src "$work"/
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
    fail=$((fail + 1))
    continue
  fi
  sed -i '/^ *proved = False,$/d; s/^\(rattle_library\|rattle_test\)(/\1(\n    proved = False,/' "$work/BUILD.bazel"
  if (cd "$work" && timeout 900 bazel test //:crypto_test $DC --test_output=errors > "$work.log" 2>&1); then
    echo "SURVIVED     $name"
    fail=$((fail + 1))
  elif grep -q "FAILED in" "$work.log"; then
    echo "caught       $name"
    pass=$((pass + 1))
  else
    echo "BUILD ERROR  $name"
    grep -m3 "^error" "$work.log"
    fail=$((fail + 1))
  fi
done
(cd "$work" && bazel shutdown > /dev/null 2>&1)
rm -rf "$work" "$work.log"
echo "caught $pass, not caught $fail"
[ "$fail" -eq 0 ]
