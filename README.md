<p align="center">
  <img src="docs/brand/banner.jpg" width="100%" alt="rattle-crypto: Hashes, MACs, and signatures. Checked against NIST vectors. The picture is of Gemheart, a deep blue rattlesnake among crystals.">
</p>

<h1 align="center">rattle-crypto</h1>

<p align="center">
  <b>Hashes, MACs, and signatures for <a href="https://github.com/anthropics/rattle">Rattle</a>, checked against published test vectors.</b>
</p>

<p align="center">
  <a href="https://github.com/jtrefry/rattle-crypto/actions/workflows/test.yml"><img src="https://github.com/jtrefry/rattle-crypto/actions/workflows/test.yml/badge.svg?branch=main" alt="Tests"></a>
  <img src="https://img.shields.io/badge/never_panics-proved-12a071" alt="Never panics: proved">
  <img src="https://img.shields.io/badge/status-research_preview-orange" alt="Status: research preview">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
</p>

<p align="center">
  <a href="#an-example">Example</a> · <a href="#reference">Reference</a> · <a href="#read-this-before-you-depend-on-it">Security</a> · <a href="#tests">Tests</a> · <a href="#try-it">Try it</a>
</p>

A small set of primitives: the ones that sign-in, sessions, API keys, and database logins need. It verifies the signatures that passkeys make, and the ones that GitHub and Stripe put on webhooks use its HMAC.

**No outside party has audited it.** Read [what that means](#read-this-before-you-depend-on-it) first.

**Building an app?** Start one level up, where more is done for you: [rattle-web](https://github.com/jtrefry/rattle-web) for websites and web apps, or [rattle-tiny-api](https://github.com/jtrefry/rattle-tiny-api) for JSON APIs. They are frameworks for building with AI, where the compiler checks the work, and this library is one of their parts. Use it directly for something of your own.

## An example

```rust
#![dialect(Rust)]
#![never_panics]

use std::process::ExitCode;

use crypto::{hmac_sha256, HmacSha256};

/// Whether a webhook came from someone who knows the secret.
fn genuine(secret: &[u8], body: &[u8], tag: &[u8]) -> bool {
    let mut mac = HmacSha256::new(secret);
    mac.update(body);
    mac.verify(tag)
}

fn main() -> ExitCode {
    let secret = b"a long random secret";
    let tag = hmac_sha256(secret, b"pay 10");
    let honest = genuine(secret, b"pay 10", &tag);
    let forged = genuine(secret, b"pay 99", &tag);
    if honest && !forged { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
```

CI builds this program on every change, and the compiler proves that it cannot panic.

## Reference

| Take | To get |
|---|---|
| `sha256`, `sha384`, and `Sha256` for data in parts | SHA-2 hashes |
| `hmac_sha256`, and `HmacSha256` for data in parts | A MAC. `verify` compares it in constant time |
| `pbkdf2_sha256(password, salt, rounds, out)` | A key from a password. It refuses zero rounds |
| `verify_p256(public_key, message, signature)` | Whether a passkey (WebAuthn's ES256) made this signature |
| `SigningKey`, `recover_secp256k1` | Ethereum's signatures: RFC 6979 nonces, and a low `s` |
| `keccak256`, `Keccak256` | Ethereum's Keccak-256, which is not SHA3-256: the padding differs |
| `ct_eq(left, right)` | Whether two secrets match, in constant time |
| `zeroize(bytes)` | Your own secret buffer, wiped |

SHA-2, HMAC, and PBKDF2 are ported from RustCrypto's [`sha2`](https://github.com/RustCrypto/hashes), [`hmac`](https://github.com/RustCrypto/MACs), and [`pbkdf2`](https://github.com/RustCrypto/password-hashes) crates, under their MIT license. See [NOTICE](NOTICE). The secp256k1 and P-256 code is written here, from SEC 1, FIPS 186-5, RFC 6979, and the complete addition formulas of [Renes, Costello, and Batina](https://eprint.iacr.org/2015/1060).

## Read this before you depend on it

- **Not audited.** No outside party has reviewed this code. Anthropic says that Rattle itself is a research preview, not for production.
- **Proved safe, tested correct.** Rattle proves that the library is memory safe and cannot panic. It does not prove that the output is right. That rests on the tests below.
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

## See it in a live game

[![A hiker on a forest path at a coiled golden rattlesnake, with a red ring that shows how far it can bite.](https://raw.githubusercontent.com/jtrefry/rattle-trail/main/docs/images/trail.jpg)](https://rattletrail.com)

**[Play Rattle Trail now](https://rattletrail.com)**, free in your browser. It is a multiplayer 3D game, and the showcase for the whole family. It signs players in with passkeys, and signs their session cookies, with this library. The [game's code](https://github.com/jtrefry/rattle-trail) is open too.

## Try it

Rattle builds on x86-64 Linux. You need `git`, `curl`, and [Bazelisk](https://github.com/bazelbuild/bazelisk) installed as `bazel`. The compiler and the libraries sit side by side in one folder:

```sh
mkdir rattle-dev && cd rattle-dev
git clone https://github.com/anthropics/rattle
git -C rattle checkout 3237c1496bb7566637d2bacf51c67d8c984d4e56
git clone https://github.com/jtrefry/rattle-crypto

# A prebuilt compiler, so you need not bootstrap it
mkdir -p rattle/rattle/build
curl -fsSL -o rattle/rattle/build/rattle https://github.com/jtrefry/rattle-tiny-api/releases/download/rattle-3237c14/rattle
echo "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0  rattle/rattle/build/rattle" | sha256sum -c
chmod +x rattle/rattle/build/rattle
```

Then run every test vector:

```sh
cd rattle-crypto && bazel test //...
```

The first build also checks the proofs of the standard library, which takes 10 minutes or more. Later builds reuse them.

## Use it in your app

Add this to `MODULE.bazel`, and `@rattle_crypto//:crypto` to the `deps` in `BUILD.bazel`:

```
bazel_dep(name = "rattle_crypto")
local_path_override(
    module_name = "rattle_crypto",
    path = "../rattle-crypto",
)
```

Rattle has no package registry, so an app names the folder of each library it uses.

## The family

| Repo | What it is |
|---|---|
| [rattle-web](https://github.com/jtrefry/rattle-web) | Websites and web apps: pages, sign-in, sessions, assets |
| [rattle-tiny-api](https://github.com/jtrefry/rattle-tiny-api) | JSON APIs: keys, a store, OpenAPI |
| [rattle-axum](https://github.com/jtrefry/rattle-axum) | The routes, extractors, WebSockets, and server under both |
| [rattle-http](https://github.com/jtrefry/rattle-http), [rattle-json](https://github.com/jtrefry/rattle-json), [rattle-crypto](https://github.com/jtrefry/rattle-crypto), [rattle-postgres](https://github.com/jtrefry/rattle-postgres), [rattle-gzip](https://github.com/jtrefry/rattle-gzip) | The parts, each usable alone |
| [rattle-trail](https://github.com/jtrefry/rattle-trail) | The showcase: a multiplayer 3D game. [Play it now](https://rattletrail.com) |

To work on this library, start with [AGENTS.md](AGENTS.md), and test with `bazel test //...` and `scripts/mutate.sh`. The [architecture](https://github.com/jtrefry/rattle-tiny-api/blob/main/docs/architecture/README.md) and [coding patterns](https://github.com/jtrefry/rattle-tiny-api/blob/main/docs/architecture/patterns.md) are shared by the whole family.

The snake at the top is Gemheart, one of the rare ones to be found in [Rattle Trail](https://github.com/jtrefry/rattle-trail).

MIT License. See [LICENSE](LICENSE). An independent project, not affiliated with Anthropic.
