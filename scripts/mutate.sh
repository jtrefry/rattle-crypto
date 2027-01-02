#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Plant one bug at a time and require the tests to catch it. Run from the
# repo root. Mutants build without proofs, for speed; a test failure is what
# counts. A second, shorter list is for the proofs: there the compiler has to
# refuse the bug. Exits nonzero if any mutant survives or cannot be applied. JOBS
# mutants run at once, 4 by default, each in its own folder. PART=2/3 plants
# only the second third of them, so that machines can share the work. ONLY=text
# plants only those with that text in their name, and WHY=1 shows what the
# compiler says about the ones in the second list.
cd "$(dirname "$0")/.."
base="../.rattle-crypto-mutant"
JOBS="${JOBS:-4}"
PART="${PART:-1/1}"
ONLY="${ONLY:-}"
WHY="${WHY:-}"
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
  'ct.rt @@ (yes & mask) | (no & !mask) @@ (yes & mask) | no @@ choice between two words'
  'ct.rt @@ (yes[index] & mask) | (no[index] & !mask) @@ (no[index] & mask) | (yes[index] & !mask) @@ choice between two secrets'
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
  'keccak.rt @@ const KECCAK_PAD: u8 = 0x01; @@ const KECCAK_PAD: u8 = 0x06; @@ keccak pad byte'
  'keccak.rt @@ block.get_mut(self.buffered) @@ block.get_mut(0) @@ keccak pad position'
  'keccak.rt @@ self.buffer.iter_mut().skip(self.buffered) @@ self.buffer.iter_mut() @@ keccak buffer fill'
  'keccak.rt @@ *lane ^= u64::from_le_bytes([ @@ *lane ^= u64::from_be_bytes([ @@ keccak input byte order'
  'keccak.rt @@ const NARROW_RATE: usize = 136; @@ const NARROW_RATE: usize = 144; @@ keccak rate'
  'keccak.rt @@ const WIDE_RATE: usize = 72; @@ const WIDE_RATE: usize = 136; @@ sha3-512 rate'
  'keccak.rt @@ const SHAKE128_RATE: usize = 168; @@ const SHAKE128_RATE: usize = 136; @@ shake128 rate'
  'keccak.rt @@ const SHA3_PAD: u8 = 0x06; @@ const SHA3_PAD: u8 = 0x01; @@ sha3 pad byte'
  'keccak.rt @@ const SHAKE_PAD: u8 = 0x1f; @@ const SHAKE_PAD: u8 = 0x06; @@ shake pad byte'
  'keccak.rt @@ *last ^= 0x80; @@ *last = 0x80; @@ keccak final pad bit shares a byte'
  'keccak.rt @@ zip(lane.to_le_bytes()) @@ zip(lane.to_be_bytes()) @@ keccak output byte order'
  'keccak.rt @@ self.read(&mut out);\n        keccak_f(&mut self.lanes); @@ self.read(&mut out); @@ shake repeats its first block'
  'wipe.rt @@ lanes.fill(0); @@ lanes.fill(1); @@ wipe lanes'
  'wipe.rt @@ bytes.fill(0); @@ bytes.fill(1); @@ wipe bytes'
  'wipe.rt @@ words.fill(0); @@ words.fill(1); @@ wipe words'
  'sha512.rt @@ 0x428a2f98d728ae22, @@ 0x428a2f98d728ae23, @@ sha512 round constant K[0]'
  'sha512.rt @@ 0xcbbb9d5dc1059ed8, @@ 0xcbbb9d5dc1059ed9, @@ sha384 initial state'
  'sha512.rt @@ 0x6a09e667f3bcc908, @@ 0x6a09e667f3bcc909, @@ sha512 initial state'
  'sha512.rt @@ a.rotate_right(1) ^ @@ a.rotate_right(2) ^ @@ sha512 schedule sigma0'
  'sha512.rt @@ (b >> 6) @@ (b >> 7) @@ sha512 schedule sigma1'
  'sha512.rt @@ e.rotate_right(41) @@ e.rotate_right(42) @@ sha512 big sigma1'
  'sha512.rt @@ a.rotate_right(39) @@ a.rotate_right(38) @@ sha512 big sigma0'
  'sha512.rt @@ if self.buffered >= WIDE_BLOCK_LEN - 16 { @@ if self.buffered > WIDE_BLOCK_LEN - 16 { @@ sha512 padding boundary'
  'sha512.rt @@ *slot = 0x80; @@ *slot = 0x01; @@ sha512 padding bit'
  'sha512.rt @@ .wrapping_mul(8); @@ .wrapping_mul(1); @@ sha512 length in bits'
  'sha512.rt @@ self.buffer.iter_mut().skip(self.buffered) @@ self.buffer.iter_mut() @@ sha512 buffer fill'
  'sha512.rt @@ self.blocks = self.blocks.wrapping_add(1);\n            self.buffered = 0; @@ self.buffered = 0; @@ sha512 block count after a buffered block'
  'hash.rt @@ Hash::Sha384 => State::Sha384(Sha384::new()), @@ Hash::Sha384 => State::Sha512(Sha512::new()), @@ one hash for another'
  'hkdf.rt @@ if key.len() > block_len { @@ if key.len() > 64 { @@ hmac long key threshold of the wide hashes'
  'hkdf.rt @@ *byte ^= IPAD ^ OPAD; @@ *byte ^= OPAD; @@ hmac outer pad of any hash'
  'hkdf.rt @@ if out.len() > digest_len * 255 { @@ if out.len() > digest_len * 256 { @@ hkdf output limit'
  'hkdf.rt @@ counter = counter.wrapping_add(1); @@ counter = counter.wrapping_add(0); @@ hkdf counter'
  'hkdf.rt @@ let mut counter = 1u8; @@ let mut counter = 0u8; @@ hkdf counter starts at one'
  'hkdf.rt @@ mac.update(last.as_slice()); @@ mac.update(&[]); @@ hkdf blocks are chained'
  'hkdf.rt @@ hmac(hash, salt, secret) @@ hmac(hash, secret, salt) @@ hkdf salt and secret'
  'mlkem.rt @@ 1703, 1626, @@ 1704, 1626, @@ ml-kem power in a product'
  'mlkem.rt @@ (rounded_quotient(u32::from(a) * 1024 + 1664) % 1024) as u16 @@ (rounded_quotient(u32::from(a) * 1024 + 1663) % 1024) as u16 @@ ml-kem rounding to 10 bits'
  'mlkem.rt @@ (rounded_quotient(u32::from(a) * 2 + 1664) % 2) as u8 @@ (rounded_quotient(u32::from(a) * 2) % 2) as u8 @@ ml-kem rounding to a bit'
  'mlkem.rt @@ u32::from(a & 1023) * 3329) + 512 @@ u32::from(a & 1023) * 3329) + 511 @@ ml-kem reading 10 bits'
  'mlkem.rt @@ u16::from(a & 1) * 1665 @@ u16::from(a & 1) * 1664 @@ ml-kem message bit'
  'mlkem.rt @@ *slot = mul(*slot, 3303); @@ *slot = mul(*slot, 3304); @@ ml-kem scale after the transform'
  'mlkem.rt @@ *b = mul(zeta, sub(*b, t)); @@ *b = mul(zeta, sub(t, *b)); @@ ml-kem transform back'
  'mlkem.rt @@ &[column, row] @@ &[row, column] @@ ml-kem matrix is transposed'
  'mlkem.rt @@ if value < Q { @@ if value <= Q { @@ ml-kem sample of 3329'
  'mlkem.rt @@ fits = fits && *a < Q && *b < Q; @@ fits = fits && *a < Q; @@ ml-kem public key with a number too large'
  'mlkem.rt @@ if !fits { @@ if false { @@ ml-kem public keys are not checked'
  'mlkem.rt @@ sub(u16::from(plus), u16::from(minus)) @@ sub(u16::from(minus), u16::from(plus)) @@ ml-kem noise sign'
  'mlkem.rt @@ let mut seeds = sha3_512(&[d, &[K as u8]]); @@ let mut seeds = sha3_512(&[d]); @@ ml-kem seed without its size'
  'mlkem.rt @@ v.add(&Poly::sample_small(seed, 6)); @@ v.add(&Poly::sample_small(seed, 5)); @@ ml-kem noise used twice'
  'mlkem.rt @@ shake256(&[&self.reject, ciphertext]) @@ shake256(&[&self.reject]) @@ ml-kem secret of a wrong ciphertext'
  'mlkem.rt @@ ct_choose(ct_eq(ciphertext, again), real, other) @@ ct_choose(true, real, other) @@ ml-kem takes a changed ciphertext'
  'mlkem.rt @@ ct_choose(ct_eq(ciphertext, again), real, other) @@ ct_choose(ct_eq(&ciphertext[..1087.min(ciphertext.len())], &again[..1087.min(again.len())]), real, other) @@ ml-kem compares all but the last byte'
  'mlkem.rt @@ ct_choose(ct_eq(ciphertext, again), real, other) @@ ct_choose(ct_eq(&ciphertext[1.min(ciphertext.len())..], &again[1.min(again.len())..]), real, other) @@ ml-kem compares all but the first byte'
  'aes.rt @@ *x = swap_within(*x, 8, 0x00f0_00ff_000f_0000); @@ *x = swap_within(*x, 8, 0x00f0_00ff_000e_0000); @@ aes shifted rows'
  'aes.rt @@ [!a, !b, c, d, e, !f, !g, h] @@ [!a, !b, c, d, e, !f, g, h] @@ aes s-box constant'
  'aes.rt @@ let t36 = t24 & t35; @@ let t36 = t24 | t35; @@ aes s-box gate'
  'aes.rt @@ b[3] ^ c[2] ^ c[7] ^ d[3], @@ b[3] ^ c[2] ^ d[3], @@ aes column mix'
  'ghash.rt @@ v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7); @@ v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 6); @@ ghash polynomial'
  'ghash.rt @@ (a << 1) ^ top ^ (top << 127) @@ (a << 1) ^ (top << 127) @@ ghash key'
  'ghash.rt @@ GhashKey { powers: [reduce(multiply(three, one)), three, two, one] } @@ GhashKey { powers: [reduce(multiply(three, two)), three, two, one] } @@ ghash power'
  'ghash.rt @@ x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) @@ x0.wrapping_mul(y3) ^ x1.wrapping_mul(y1) @@ multiplication without carries'
  'ghash.rt @@ (u128::from((extra.len() as u64).wrapping_mul(8)) << 64) @@ (u128::from(extra.len() as u64) << 64) @@ ghash length in bits'
  'chacha20.rt @@ state[b] = rotate(state[b] ^ state[c], 7); @@ state[b] = rotate(state[b] ^ state[c], 8); @@ chacha20 rotation'
  'chacha20.rt @@ for _ in 0..10 { @@ for _ in 0..9 { @@ chacha20 rounds'
  'chacha20.rt @@ Lanes::from_array([0, 1, 2, 3]) @@ Lanes::from_array([0, 1, 2, 2]) @@ chacha20 uses a block twice'
  'poly1305.rt @@ let low = pick(reaches, low, sum.low); @@ let low = pick(0, low, sum.low); @@ poly1305 last subtraction'
  'poly1305.rt @@ let (low, carry) = sum.low.carrying_add(low, false);\n    let (middle, carry) = sum.middle.carrying_add(middle, carry); @@ let (low, _) = sum.low.carrying_add(low, false);\n    let (middle, carry) = sum.middle.carrying_add(middle, false); @@ poly1305 carry of a block'
  'aead.rt @@ !ct_eq(&self.tag(nonce, extra, data), tag) @@ !ct_eq(&self.tag(nonce, extra, data)[..15], &tag[..15]) @@ tag without its last byte'
  'aead.rt @@ !ct_eq(&self.tag(nonce, extra, data), tag) @@ !ct_eq(&self.tag(nonce, &[], data), tag) @@ extra data is not checked'
  'aead.rt @@ aes_counter(aes, nonce, 2, data) @@ aes_counter(aes, nonce, 1, data) @@ gcm first block number'
  'aead.rt @@ chacha20(key, 1, nonce, data) @@ chacha20(key, 0, nonce, data) @@ chacha20-poly1305 first block number'
  'aead.rt @@ u128::from(extra.len() as u64) | (u128::from(data.len() as u64) << 64) @@ u128::from(data.len() as u64) | (u128::from(extra.len() as u64) << 64) @@ chacha20-poly1305 order of the lengths'
  'modular.rt @@ choose(borrow & (extra ^ 1) & 1, a, &less) @@ choose(borrow, a, &less) @@ reduce ignores the carry'
  'modular.rt @@ any |= *limb;\n    }\n    ((any | any.wrapping_neg()) >> 63) ^ 1 @@ any |= *limb;\n    }\n    (any >> 63) ^ 1 @@ zero test'
  'modular.rt @@ any |= *a ^ *b;\n    }\n    ((any | any.wrapping_neg()) >> 63) ^ 1 @@ any |= *a ^ *b;\n    }\n    (any >> 63) ^ 1 @@ equality test'
  'modular.rt @@ borrow = next; @@ borrow = next && index > 0; @@ subtract borrow chain'
  'modular.rt @@ add_scaled(&less, &self.m, borrow); @@ add_scaled(&less, &self.m, 1); @@ sub adds the modulus back always'
  'modular.rt @@ over as u64 + more as u64 @@ more as u64 @@ montgomery top carry'
  'modular.rt @@ for place in (0..64u32).rev() { @@ for place in (0..63u32).rev() { @@ power skips the top bit'
  'modular.rt @@ bytes.rchunks(8) @@ bytes.chunks(8) @@ order of the limbs that are read'
  'x25519.rt @@ [4623270, 0, 0, 0] @@ [4623308, 0, 0, 0] @@ x25519 curve constant'
  'x25519.rt @@ scalar[0] &= 0xfffffffffffffff8; @@ scalar[0] &= 0xfffffffffffffffc; @@ x25519 low bits of the key'
  'x25519.rt @@ | 0x4000000000000000; @@ | 0; @@ x25519 high bit of the key'
  'x25519.rt @@ point[3] &= 0x7fffffffffffffff; @@ point[3] &= 0xffffffffffffffff; @@ x25519 top bit of the other side'
  'x25519.rt @@ if is_zero(&limbs) == 1 { None } else { Some(shared) } @@ Some(shared) @@ x25519 result of all zeros'
  'x25519.rt @@ for index in (0..255usize).rev() { @@ for index in (0..254usize).rev() { @@ x25519 bits of the key'
  'x25519.rt @@ let x = choose(swapped, &bx, &ax); @@ let x = ax; @@ x25519 last swap'
  'weierstrass.rt @@ if is_equal(&f.mul(&y, &y), &right) == 0 { @@ if is_zero(&right) == 1 { @@ key off the curve'
  'weierstrass.rt @@ if !below(&x, &self.field) || !below(&y, &self.field) { @@ if !below(&y, &self.field) { @@ key x out of range'
  'weierstrass.rt @@ if !below(&x, &self.field) || !below(&y, &self.field) { @@ if !below(&x, &self.field) { @@ key y out of range'
  'weierstrass.rt @@ z: twice(&twice(&f.mul(&yz, &yy))), @@ z: twice(&f.mul(&yz, &yy)), @@ doubling'
  'weierstrass.rt @@ z: f.add(&f.mul(&yz, &difference), &f.mul(&xy, &spread)), @@ z: f.add(&f.mul(&yz, &sum), &f.mul(&xy, &spread)), @@ addition'
  'weierstrass.rt @@ for _ in 0..16 { @@ for _ in 0..15 { @@ digits of the number to multiply with'
  'weierstrass.rt @@ (a ^ b).wrapping_sub(1) >> 63 @@ (a ^ b ^ 1).wrapping_sub(1) >> 63 @@ which multiple is picked'
  'weierstrass.rt @@ (true, true) => out = self.add(&out, &both), @@ (true, true) => out = self.add(&out, p), @@ shared bit'
  'weierstrass.rt @@ if below(&value, &self.order) && is_zero(&value) == 0 { @@ if is_zero(&value) == 0 { @@ private key above the order'
  'weierstrass.rt @@ if below(&value, &self.order) && is_zero(&value) == 0 { @@ if below(&value, &self.order) { @@ private key of zero'
  'ecdsa.rt @@ if below(&value, &curve.order) { @@ if is_equal(&value, &curve.order.m) == 0 { @@ signature number above the order'
  'ecdsa.rt @@ if *rest.first()? < 0x80 { @@ if rest.is_empty() { @@ padded integer'
  'ecdsa.rt @@ [first, ..] if *first < 0x80 => bytes, @@ [_, ..] => bytes, @@ negative integer'
  'ecdsa.rt @@ let (body, rest) = element(signature, 0x30)?;\n    if !rest.is_empty() { @@ let (body, rest) = element(signature, 0x30)?;\n    if rest.len() > 9000 { @@ bytes after the signature'
  'ecdsa.rt @@ let (s, rest) = element(rest, 0x02)?;\n    if !rest.is_empty() { @@ let (s, rest) = element(rest, 0x02)?;\n    if rest.len() > 9000 { @@ bytes inside the sequence'
  'ecdsa.rt @@ if head[0] != tag || head[1] >= 0x80 { @@ if head[1] >= 0x80 { @@ der tag'
  'ecdsa.rt @@ if digits.len() > N.saturating_mul(8) { @@ if digits.len() > 9000 { @@ integer with too many bytes'
  'ecdsa.rt @@ is_equal(&order.reduce(&x, 0), &r) == 1 @@ is_equal(&x, &r) == 1 @@ x above the order'
  'ecdsa.rt @@ let u1 = order.leave(&order.mul(&z, &inverse)); @@ let u1 = order.leave(&inverse); @@ hash ignored'
  'ecdsa.rt @@ bytes.get(..N.saturating_mul(8)).unwrap_or(bytes) @@ bytes @@ hash longer than the order'
  'ecdsa.rt @@ let [4, key @ ..] = public_key else { @@ let [_, key @ ..] = public_key else { @@ form of the public key'
  'ecdsa.rt @@ let high = digits.first().map_or(false, |byte| *byte >= 0x80); @@ let high = false; @@ signature with a negative integer'
  'ecdsa.rt @@ .take(31).take_while( @@ .take(0).take_while( @@ signature with a padded integer'
  'p256.rt @@ x: [0x79e730d418a9143c, @@ x: [0x79e730d418a9143d, @@ p256 generator x'
  'p256.rt @@ b: [0xd89cdf6229c4bddf, @@ b: [0xd89cdf6229c4bdde, @@ p256 curve constant'
  'p256.rt @@ let [4, other @ ..] = other else { @@ let [_, other @ ..] = other else { @@ p256 form of the other key'
  'p256.rt @@ let product = order.mul(&order.enter(&r), &secret); @@ let product = secret; @@ p256 signature without r'
  'p384.rt @@ 0x3dd0756649c0b528, @@ 0x3dd0756649c0b529, @@ p384 generator x'
  'p384.rt @@ 0xecec196accc52973, @@ 0xecec196accc52975, @@ p384 order'
  'nonce.rt @@ value: [1; 32] @@ value: [0; 32] @@ rfc6979 starting value'
  'nonce.rt @@ nonces.mix(1, &seed); @@ nonces.mix(0, &seed); @@ rfc6979 second step'
  'nonce.rt @@ data.extend_from_slice(seed); @@ data.extend_from_slice(&seed[..seed.len().min(32)]); @@ nonce without the message'
  'secp256k1.rt @@ subtract(&other, &s) @@ subtract(&s, &other) @@ which s is low'
  'secp256k1.rt @@ [0x59f2815b16f81798, @@ [0x59f2815b16f81799, @@ generator x'
  'secp256k1.rt @@ f.add(&triple(&six), &three) @@ triple(&six) @@ curve constant'
  'secp256k1.rt @@ if below == 1 && is_zero(&value) == 0 @@ if below == 1 @@ scalar accepts zero'
  'secp256k1.rt @@ if below == 1 && is_zero(&value) == 0 @@ if is_zero(&value) == 0 @@ scalar accepts the order'
  'secp256k1.rt @@ if is_equal(&FIELD.mul(&root, &root), &square) == 0 { @@ if is_zero(&square) == 1 { @@ x off the curve'
  'secp256k1.rt @@ (FIELD.leave(&root)[0] & 1) ^ u64::from(odd) @@ (FIELD.leave(&root)[0] & 1) @@ recovery bit ignored'
  'secp256k1.rt @@ ORDER.leave(&ORDER.neg(&ORDER.mul(&z, &inverse))) @@ ORDER.leave(&ORDER.mul(&z, &inverse)) @@ recovery hash sign'
  'secp256k1.rt @@ odd: (y[0] ^ low) & 1 == 1 @@ odd: y[0] & 1 == 1 @@ odd bit after negating s'
  'secp256k1.rt @@ &ORDER.leave(&z)); @@ &from_bytes(hash)); @@ rfc6979 hash is reduced'
  'secp256k1.rt @@ let s = choose(low, &other, &s); @@ let s = s; @@ high s'
  'rsa.rt @@ found == right @@ found[..found.len() - 1] == right[..right.len() - 1] @@ pkcs1 last byte'
  'rsa.rt @@ found == right @@ found.ends_with(digest.as_slice()) @@ pkcs1 padding is not checked'
  'rsa.rt @@ *one = 1; @@ *one = 2; @@ pkcs1 block type'
  'rsa.rt @@ let [text @ .., 0xbc] = text else { @@ let [text @ .., _] = text else { @@ pss last byte'
  'rsa.rt @@ if masked.first().map_or(true, |byte| *byte & !keep != 0) { @@ if masked.is_empty() { @@ pss bits above the modulus'
  'rsa.rt @@ if zeros.iter().any(|byte| *byte != 0) { @@ if zeros.len() > 9000 { @@ pss zeros'
  'rsa.rt @@ let [zeros @ .., 1] = padding else { @@ let [zeros @ .., _] = padding else { @@ pss one'
  'rsa.rt @@ again.update(&[0; 8]); @@ again.update(&[0; 7]); @@ pss prefix'
  'rsa.rt @@ again.finalize().as_slice() == digest @@ again.finalize().as_slice()[1..] == digest[1..] @@ pss hash'
  'rsa.rt @@ if !below(&base, &modulus) { @@ if false { @@ rsa signature above the modulus'
  'rsa.rt @@ if bits < 2048 || @@ if @@ rsa short key'
  'rsa.rt @@ last & 1 == 0 @@ last & 1 == 7 @@ rsa even modulus'
  'rsa.rt @@ exponent & 1 == 0 || exponent < 3 @@ exponent & 1 == 0 @@ rsa exponent of one'
  'rsa.rt @@ exponent & 1 == 0 || exponent < 3 @@ exponent < 3 @@ rsa even exponent'
  'rsa.rt @@ 0x02, 0x02, 0x05, 0x00, @@ 0x02, 0x03, 0x05, 0x00, @@ rsa name of a hash'
  'rsa.rt @@ counter = counter.wrapping_add(1); @@ counter = counter.wrapping_add(0); @@ pss mask counter'
  'rsa.rt @@ for _ in top..size { @@ for _ in top..size - 1 { @@ rsa constants'
)

# These only matter for a few inputs out of very many, or for what no test can
# see. So the proofs have to notice them.
refused=(
  'ct.rt @@ for index in 0..left.len() { @@ for index in 1..left.len() { @@ proof: a comparison that skips a byte'
  'ct.rt @@ for index in 0..N { @@ for index in 1..N { @@ proof: a choice that skips a byte'
  'hkdf.rt @@ if out.len() > digest_len * 255 { @@ if out.len() > digest_len * 254 { @@ proof: hkdf refuses a length that it can fill'
  'wipe.rt @@ bytes.fill(0); @@ bytes.fill(1); @@ proof: wiping'
  'mlkem.rt @@ 1_290_167 @@ 1_290_168 @@ proof: ml-kem remainder'
  'mlkem.rt @@ 10_321_340 @@ 10_321_339 @@ proof: ml-kem quotient'
  'mlkem.rt @@ ct_choose(ct_eq(ciphertext, again), real, other) @@ ct_choose(ct_eq(&ciphertext[..1087.min(ciphertext.len())], &again[..1087.min(again.len())]), real, other) @@ proof: ml-kem compares all but the last byte'
  'poly1305.rt @@ let (middle, carry) = x1.carrying_add(0, carry); @@ let (middle, carry) = x1.carrying_add(0, false); @@ proof: poly1305 carry of a product'
  'poly1305.rt @@ high: sum.high + 1 + carry as u64 @@ high: sum.high + 1 @@ proof: poly1305 carry of a block'
  'poly1305.rt @@ let reaches = (sum.high + carry as u64) >> 2; @@ let reaches = sum.high >> 2; @@ proof: poly1305 number just below 2^130'
  'poly1305.rt @@ high: high & 0x0fff_fffc_0fff_fffc @@ high: high & 0x0fff_fffc_0fff_ffff @@ proof: poly1305 bits that have to be clear'
  'modular.rt @@ choose(borrow & (extra ^ 1) & 1, a, &less) @@ choose(borrow, a, &less) @@ proof: reduce ignores the carry'
  'modular.rt @@ over as u64 + more as u64 @@ more as u64 @@ proof: montgomery top carry'
  'modular.rt @@ let (sum, high) = add_scaled(sum, a, b); @@ let (sum, high) = add_scaled(sum, a, b & 0x7fffffffffffffff); @@ proof: montgomery highest bit of a limb'
  'rsa.rt @@ if low.wrapping_mul(inv) != u64::MAX { @@ if low == 0 { @@ proof: rsa inverse is not checked'
  'rsa.rt @@ if signature.len() != self.modulus.len() { @@ if signature.len() > self.modulus.len() { @@ proof: rsa short signature'
  'x25519.rt @@ inv: 0x86bca1af286bca1b, @@ inv: 0x86bca1af286bca1d, @@ proof: x25519 inverse'
)
mutants+=("${refused[@]}")

# Every mutant belongs to exactly one part.
picked=()
for ((at = ${PART%/*} - 1; at < ${#mutants[@]}; at += ${PART#*/})); do
  picked+=("${mutants[$at]}")
done
mutants=()
for m in "${picked[@]}"; do
  if [[ "${m##* @@ }" == *"$ONLY"* ]]; then mutants+=("$m"); fi
done

# recheck MODULE: check the proofs of one module, which takes seconds. The whole
# library would take many minutes, and the other modules don't change.
recheck() {
  timeout 900 bazel run //:crypto.dev $DC --color=no --curses=no -- --only "$1"
}

# try_mutant FOLDER MUTANT: print one result line.
try_mutant() {
  local work="$1" m="$2" name
  name="${m##* @@ }"
  rm -rf "$work" && mkdir "$work"
  cp -r BUILD.bazel MODULE.bazel .bazelrc .bazelversion proofs specs src "$work"/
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
  cp "$work/BUILD.bazel" "$work/proved"
  sed -i '/^ *proved = False,$/d; s/^\(rattle_library\|rattle_test\)(/\1(\n    proved = False,/' "$work/BUILD.bazel"
  if [[ "$name" == "proof: "* ]]; then
    local module="${m%%.rt @@ *}"
    # It has to build without the proofs, so that nothing else is wrong with it,
    # and without the mistake, the same check has to pass.
    if ! (cd "$work" && timeout 900 bazel build //:crypto $DC > "$work.log" 2>&1); then
      echo "BUILD ERROR  $name"
      grep -m3 "^error" "$work.log"
      return
    fi
    cp "$work/src/$module.rt" "$work/mistake"
    cp "src/$module.rt" "$work/src/"
    mv "$work/proved" "$work/BUILD.bazel"
    if ! (cd "$work" && recheck "$module" > "$work.log" 2>&1); then
      echo "BUILD ERROR  $name"
      grep -m3 "^error\|^ERROR" "$work.log"
      return
    fi
    mv "$work/mistake" "$work/src/$module.rt"
    if (cd "$work" && recheck "$module" > "$work.log" 2>&1); then
      echo "SURVIVED     $name"
    elif grep -q "^error" "$work.log"; then
      echo "caught       $name"
      if [ -n "$WHY" ]; then grep -m1 -A3 "^error" "$work.log"; fi
    else
      echo "BUILD ERROR  $name"
      grep -m3 "^error\|^ERROR" "$work.log"
    fi
    return
  fi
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
