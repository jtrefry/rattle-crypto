# rattle-crypto

SHA-256, SHA-384, HMAC-SHA-256, PBKDF2-HMAC-SHA-256, Keccak-256, ECDSA on secp256k1, ECDSA verification on P-256, and constant-time comparison for [Rattle](https://github.com/anthropics/rattle).

**Building an app?** This is one of the parts. Start with [Rattle Web](https://github.com/jtrefry/rattle-web) for websites and web apps, or [Rattle Tiny API](https://github.com/jtrefry/rattle-tiny-api) for JSON APIs: frameworks for building with AI, where the compiler checks the work.

This library is part of [Rattle Tiny API](https://github.com/jtrefry/rattle-tiny-api). `rattle-postgres` uses it for SCRAM sign-in and `rattle-axum` for Bearer key checks. Goals, architecture, and coding patterns live in that repository:

- [Architecture](https://github.com/jtrefry/rattle-tiny-api/blob/main/docs/architecture/README.md)
- [Coding patterns](https://github.com/jtrefry/rattle-tiny-api/blob/main/docs/architecture/patterns.md)
- [Library plan](https://github.com/jtrefry/rattle-tiny-api/blob/main/docs/plans/libraries.md)

The code is ported from RustCrypto's [`sha2`](https://github.com/RustCrypto/hashes), [`hmac`](https://github.com/RustCrypto/MACs), and [`pbkdf2`](https://github.com/RustCrypto/password-hashes) crates, under their MIT license. See [NOTICE](NOTICE). The secp256k1 and P-256 code is written here, from SEC 1, FIPS 186-5, RFC 6979, and the complete addition formulas of [Renes, Costello, and Batina](https://eprint.iacr.org/2015/1060).

## Public API

- `sha256(data)`, and `Sha256` with `new`, `update`, and `finalize` for streaming
- `hmac_sha256(key, data)`, and `HmacSha256` with `new`, `update`, `finalize`, and `verify`
- `pbkdf2_sha256(password, salt, rounds, out)`, which returns `Error` for zero rounds or an output length outside RFC 8018's range
- `keccak256(data)`, and `Keccak256` with `new`, `update`, and `finalize` for streaming. This is Ethereum's Keccak-256 with the original `0x01` padding, not FIPS 202 SHA3-256, so the digests differ.
- `sha384(data)`
- `SigningKey`, a secp256k1 private key, with `new`, `public_key`, and `sign`. Nonces come from RFC 6979 and `s` is always low, as Ethereum requires.
- `recover_secp256k1(hash, signature, odd)`, the public key that made a signature, like Ethereum's `ecrecover`
- `verify_p256(public_key, message, signature)`, for the DER signatures passkeys make (WebAuthn's ES256). It hashes the message with SHA-256 itself.
- `ct_eq(left, right)`
- `zeroize(bytes)`, for callers' own secret buffers
- `DIGEST_LEN` (32) and `BLOCK_LEN` (64)

```rust
let tag = crypto::hmac_sha256(b"key", b"message");

let mut mac = crypto::HmacSha256::new(b"key");
mac.update(b"message");
assert!(mac.verify(&tag));

let mut key = [0u8; 32];
crypto::pbkdf2_sha256(b"password", b"salt", 600_000, &mut key)?;
```

## Security

Read this before you depend on it.

- **Not audited.** No outside party has reviewed this code.
- **Proved safe, tested correct.** Rattle proves the library is memory safe. It does not prove the output matches FIPS 180-4. That rests on the tests below.
- **Timing.** The hash and MAC do no table lookups and no branches on secret data. `ct_eq` and `HmacSha256::verify` read every byte and pass the running result through `black_box`. Rattle's threat model leaves timing side channels out of scope, so this is a best effort. Lengths are not secret.
- **Wiping.** Key blocks, pads, schedules, and intermediate values are zeroed when done, and hasher state is zeroed on drop. Rattle has no volatile writes, so this is also best effort. Copies the compiler makes for moves and registers are not covered.
- **`verify` needs the full tag.** A short tag is refused, so a caller cannot be made to accept a prefix.
- **secp256k1.** Scalar multiplication does the same work for every key and picks results by mask, best effort as above. A recovered key proves nothing until you compare it with the one you expect. Signatures are malleable: `s` and its negative both recover, so never use signature bytes as an id.
- **P-256.** It only verifies, and every input is public, so it does not try to hide timing. It refuses keys off the curve and any encoding but strict DER. Signatures are malleable here too.
- **PBKDF2 rounds.** The function takes any count of at least 1, since protocols such as SCRAM fix the count. For stored passwords, pick a high one: OWASP suggests 600,000 for PBKDF2-HMAC-SHA-256.
- **Messages under 2^64 bits.** That is FIPS 180-4's limit.

## Tests

- NIST CAVP `SHA256ShortMsg` (all 65), a sample of `SHA256LongMsg`, and all 100 `SHA256Monte` checkpoints
- 1,000,000 bytes of `a`, fed in uneven pieces
- Every message length from 0 to 300 bytes, and every split point around the block edges
- RFC 4231 HMAC-SHA-256 cases 1 to 7
- HMAC keys of 0 to 200 bytes against data of 0 to 1,000 bytes
- RFC 7914 section 11 PBKDF2-HMAC-SHA-256, plus odd lengths and multi-block output
- `verify` refusing a flipped bit, a short tag, and an empty tag
- `ct_eq` catching every single-bit flip
- Keccak-256 known answers, every length from 0 to 300 bytes, and every split around the 136-byte block edge
- The same sponge with SHA-3 padding against Python's `hashlib.sha3_256` (OpenSSL), so a permutation slip cannot hide behind Keccak-only vectors
- NIST CAVP SHA-384 messages, and every length from 0 to 300 bytes
- Wycheproof's secp256k1 signatures: each valid one recovers to its key, and each invalid one does not
- All 484 of Wycheproof's P-256 signatures with SHA-256, 310 of them invalid, plus every single-byte change to a valid one
- 24 signatures, including edge keys and hashes, from a reference signer checked against a published RFC 6979 signature
- The identity, opposite points, and both moduli's wraparound

`scripts/fetch_vectors.sh` downloads the NIST, RFC, and Wycheproof files, checks their SHA-256 hashes, and writes `src/vectors.rt`. Each value is checked against Python's `hashlib` and `hmac` (OpenSSL) on the way, and the edge cases come from them too. `hashlib` has no Keccak-256, so the script carries a small reference sponge, checks it against `hashlib.sha3_256` at every length from 0 to 300 bytes and against Ethereum's empty-input digest, and only then uses it for Keccak-256 values.

`scripts/mutate.sh` plants one bug at a time, such as a wrong round constant, rotation, pad byte, padding edge, block index, or comparison, and requires the tests to catch each one.

## Clone

Develop on x86-64 Linux. Sibling clones under one parent folder are the local Bazel layout:

```
git clone https://github.com/anthropics/rattle.git
git clone https://github.com/jtrefry/rattle-crypto.git
git clone https://github.com/jtrefry/rattle-tiny-api.git
```

`MODULE.bazel` points `rattle` at `../rattle/rattle`.

## Build and test

```
bazel test //:crypto_test
scripts/mutate.sh
```
