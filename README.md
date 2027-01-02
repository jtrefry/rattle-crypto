<p align="center">
  <img src="docs/brand/banner.jpg" width="100%" alt="rattle-framework-crypto: Hashes, HMAC and signatures. Tested against official values. The picture is of Gemheart, a deep blue rattlesnake among crystals.">
</p>

<h1 align="center">rattle-framework-crypto</h1>

<p align="center">
  <b>Hashes, HMAC and signatures for <a href="https://github.com/anthropics/rattle">Rattle</a>, tested against official values.</b>
</p>

<p align="center">
  <a href="https://github.com/jtrefry/rattle-framework-crypto/actions/workflows/test.yml"><img src="https://github.com/jtrefry/rattle-framework-crypto/actions/workflows/test.yml/badge.svg?branch=main" alt="Tests"></a>
  <img src="https://img.shields.io/badge/never_panics-proved-12a071" alt="Never panics: proved">
  <img src="https://img.shields.io/badge/status-research_preview-orange" alt="Status: research preview">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
</p>

<p align="center">
  <a href="#the-design">The design</a> · <a href="#an-example">Example</a> · <a href="#what-is-included">What is included</a> · <a href="#how-do-i-add-this-library-to-my-app">How do I add this library to my app?</a> · <a href="https://github.com/jtrefry/rattle-framework">All libraries</a>
</p>

## The design

This library has the cryptography that the other libraries need. It can hash data, sign it, check signatures, encrypt it, and let two computers agree on a secret over an open line. Each of these is a plain function or a small type that takes bytes and returns bytes.

**Building an app?** Start with a framework: [rattle-framework-web](https://github.com/jtrefry/rattle-framework-web) for websites, or [rattle-framework-api](https://github.com/jtrefry/rattle-framework-api) for JSON APIs. This library is one of the parts they are built from, and you can also use it on its own.

## Why it is built this way

Session cookies, passkeys, PostgreSQL logins and HTTPS all depend on cryptography, and Rattle's standard library does not have any. Existing libraries in C or Rust cannot be used, because the compiler could not prove that they never crash.

Cryptography is easy to get wrong in ways that nobody notices. So this library contains only what is needed, and it is tested against the official test values that other cryptography projects use.

## An example

This program checks that a message really came from someone who knows a shared secret. Payment services sign their webhooks this way.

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

The honest message is accepted. The forged one, with a different amount, is not. CI builds this program on every change, and the compiler proves that it cannot panic.

## What is included

For everyday use:

| Name | What it does |
|---|---|
| `sha256`, `sha384`, `sha512` | Hashes data with SHA-2. Use `Sha256` and its siblings if the data comes in pieces |
| `hmac_sha256`, `HmacSha256` | Signs data with a shared secret. `verify` checks such a signature safely |
| `pbkdf2_sha256(password, salt, rounds, out)` | Turns a password into a key, slowly on purpose. For stored passwords, OWASP recommends 600,000 rounds |
| `verify_p256(public_key, message, signature)` | Checks a passkey's signature (ES256) |
| `SigningKey`, `recover_secp256k1` | Creates and checks Ethereum signatures |
| `keccak256`, `Keccak256` | Ethereum's hash function. It is not the same as SHA3-256 |
| `ct_eq(left, right)` | Compares two secrets without revealing, through timing, how much of them matches |
| `ct_choose(flag, yes, no)` | Picks one of two secrets without revealing which |
| `zeroize(bytes)` | Overwrites a secret in memory with zeros |

For protocols such as TLS. These are the parts that a protocol is made of, and they are easy to put together in a wrong way. If you want an encrypted connection, use [rattle-framework-tls](https://github.com/jtrefry/rattle-framework-tls) and not these:

| Name | What it does |
|---|---|
| `MlKem768`, `mlkem768_encapsulate` | The key exchange that a quantum computer cannot break, as far as anyone knows (FIPS 203) |
| `X25519Key` | The key exchange that most connections use today. TLS combines it with ML-KEM |
| `P256Key` | Signs with P-256, or agrees on a secret with it |
| `verify_ecdsa`, `RsaPublicKey` | Checks the signatures that certificates have: ECDSA on P-256 and P-384, and RSA |
| `AeadKey` | Encrypts data and notices every change to it, with ChaCha20-Poly1305 or AES-GCM |
| `Hash`, `Hasher`, `hmac`, `hkdf_extract`, `hkdf_expand` | The same hashes, HMAC and key derivation, where the hash is chosen while the program runs |

## Where the code comes from

Most of it is ported from projects that many people use and have reviewed. The hashes, HMAC, key derivation and ciphers come from [RustCrypto](https://github.com/RustCrypto), and ML-KEM from Cryspen's [libcrux](https://github.com/cryspen/libcrux). [NOTICE](NOTICE) has the version of each one and its license.

The code for X25519, for P-256, P-384 and secp256k1, and for RSA was written for this library. It follows the standards (RFC 7748, SEC 1, FIPS 186-5, RFC 6979 and RFC 8017) and the formulas of [Renes, Costello and Batina](https://eprint.iacr.org/2015/1060). All of it uses the same arithmetic for large numbers, and the compiler proves that this arithmetic is right.

## Good to know

- **Always compare secrets with `ct_eq` or `verify`,** never with `==`. An ordinary comparison stops at the first difference, and an attacker can measure how long it took.
- **Protection against timing attacks is best effort.** The code never decides anything, or picks a place in memory, by a secret. Rattle does not guarantee how the compiler translates that, so we check the machine code instead: see [How it is tested](#how-it-is-tested). Checking signatures makes no attempt to hide timing, because everything in it is public.
- **Prefer ChaCha20-Poly1305 to AES-GCM.** Processors have instructions for AES, but Rattle cannot use them yet. So here ChaCha20-Poly1305 is about four times as fast.
- **Never use a nonce twice with the same `AeadKey`.** Anyone who sees both texts could then read them, and change them.
- **Erasing secrets is best effort too.** The library overwrites its secrets when it is done with them, but the compiler may have made copies.
- **Do not use a signature as a unique ID.** For the kinds that use a curve, someone can turn a valid signature into a second valid one without knowing the key.
- **After `recover_secp256k1`, compare the key** with the one that you expect. Any signature gives you some key.
- `verify` needs the complete HMAC. It refuses a shortened one.
- Messages can be up to 2^64 bits long, which is the limit of the SHA-256 standard.

## How it is tested

The proof covers crashes, memory safety and the arithmetic that is listed [below](#before-you-use-it-in-production), but it cannot show that a hash is the right one. These tests do:

- **Official test values** from NIST for SHA-2 and ML-KEM, and from the RFCs for HMAC, HKDF, PBKDF2, X25519, ChaCha20, Poly1305 and RFC 6979 signatures
- **Google's Wycheproof tests** for everything that has any: about 6,000 cases. Almost half of them are wrong in ways that have fooled other libraries, and have to be refused
- **Comparison with OpenSSL.** `scripts/compare.py` asks this library and OpenSSL the same questions, with random inputs and with inputs that are all zeros or all ones. Each one also has to open what the other encrypted, and accept what the other signed. We asked 40 million questions this way, and the answers never differed
- **Every step for every secret.** `scripts/timing.py` runs each function with different secrets, and writes down the address of every instruction and of everything that it reads or writes. All of these have to be the same. It also looks for divisions, whose time can depend on the numbers
- **Small changes.** Tests flip single bits in signatures, keys, ciphertexts and codes, and check that each one is refused
- **Bugs added on purpose.** `scripts/mutate.sh` adds one bug at a time, such as a wrong constant or a missing check, and makes sure that a test fails each time. For bugs that only matter for a few inputs out of very many, such as a lost carry, the compiler has to refuse the program

`scripts/fetch_vectors.sh` downloads the official values, checks them, and writes them to `src/vectors.rt` and `src/answers`.

## How do I add this library to my app?

How you add this library depends on how you created the app. An app that you created with the rattle-framework script already has that script in its folder. An app that you set up by hand needs a clone of this library, or the shared instructions on the start page.

### How do I add it with the script?

If you created your app with [rattle-framework](https://github.com/jtrefry/rattle-framework/blob/main/docs/start.md), the script can add this library. It also adds any other libraries that this one needs. Run this in the app's folder:

```sh
python3 libs/rattle-framework/scripts/app.py add crypto
```

### How do I add it from a clone?

If you set up your app by hand, clone this library so that it sits next to the app. Bazel then needs to know the module name and the folder. Add this to `MODULE.bazel`, and add `@rattle_framework_crypto//:crypto` to the `deps` in `BUILD.bazel`:

```
bazel_dep(name = "rattle_framework_crypto")
local_path_override(
    module_name = "rattle_framework_crypto",
    path = "../rattle-framework-crypto",
)
```

The module name is `rattle_framework_crypto`. The path `../rattle-framework-crypto` points at that clone.

### Where do I find the registry instructions?

The shared registry and clone instructions are on [Start an app](https://github.com/jtrefry/rattle-framework/blob/main/docs/start.md). That page covers the unofficial community registry and how to add a listed library by module name. For this library, the module is `rattle_framework_crypto`.

## Run the example yourself

You need x86-64 Linux, `git`, `curl`, and [Bazelisk](https://github.com/bazelbuild/bazelisk) installed as `bazel`. Put the compiler and the libraries next to each other in one folder:

```sh
mkdir rattle-dev && cd rattle-dev
git clone https://github.com/anthropics/rattle
git -C rattle checkout 3237c1496bb7566637d2bacf51c67d8c984d4e56
git clone https://github.com/jtrefry/rattle-framework-crypto

# Download the compiler, so that you do not have to build it
mkdir -p rattle/rattle/build
curl -fsSL -o rattle/rattle/build/rattle https://github.com/jtrefry/rattle-framework-api/releases/download/rattle-3237c14/rattle
echo "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0  rattle/rattle/build/rattle" | sha256sum -c
chmod +x rattle/rattle/build/rattle
```

Then run all the tests:

```sh
cd rattle-framework-crypto
bazel test //...
```

The first build takes 10 minutes or more, because it also checks the proofs of Rattle's own library. Later builds are much faster.

## See it in a real game

[![A hiker on a forest path at a coiled golden rattlesnake, with a red ring that shows how far it can bite.](https://raw.githubusercontent.com/jtrefry/rattle-trail/main/docs/images/trail.jpg)](https://rattletrail.com)

**[Play Rattle Trail now](https://rattletrail.com)**, free in your browser. It is a multiplayer 3D game, and the showcase for the whole family. It signs players in with passkeys, and signs their session cookies, with this library. The [game's code](https://github.com/jtrefry/rattle-trail) is open too.

## Before you use it in production

- **Rattle is a research preview.** Anthropic says that it has not been security audited and should not be used in production. The same is true of this library.
- **Know what the proof covers.** The compiler proves that this library is memory safe and can never panic. It also proves these facts, for every input:
  - `ct_eq` returns `true` exactly when both sides hold the same bytes, and `ct_choose` returns the right one of its two secrets.
  - The arithmetic for large numbers, which X25519, the curves and RSA use, gives the right results: adding, subtracting, choosing and Montgomery multiplication, for numbers of any size.
  - Poly1305's arithmetic never loses a carry.
  - ML-KEM's arithmetic gives the remainders and roundings that the standard defines. And its secret is the real one exactly when the whole ciphertext matches, and otherwise another one.
  - An RSA signature that is longer or shorter than the key is always refused.
  - `hkdf_expand` always fills a key of up to 8,160 bytes. So it can't fail for a key that a protocol needs.
  - `zeroize` sets every byte to zero.

  It does not prove how long any of this takes, that the optimizer keeps the writes of `zeroize`, or that no other copy of a secret is left in memory. It also does not prove that the functions which use this arithmetic put it together as the standards say. For everything else, we use tests. [Rattle's threat model](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md) explains what the proofs assume.
- **Running out of memory** still stops the program.
- **Not audited.** No one outside this project has reviewed this code.

## More

This is one of the small libraries that make up [rattle-framework](https://github.com/jtrefry/rattle-framework). Its documentation explains [the goals](https://github.com/jtrefry/rattle-framework/blob/main/docs/goals.md), [how the libraries fit together](https://github.com/jtrefry/rattle-framework/blob/main/docs/dependencies.md), and [every feature you can use today](https://github.com/jtrefry/rattle-framework/blob/main/docs/features.md).

To work on this library, start with [AGENTS.md](AGENTS.md). Run the tests with `bazel test //...` and `scripts/mutate.sh` on x86-64 Linux. The comparison with OpenSSL needs version 3.5 or later, and the check of every step needs Valgrind.

The snake at the top is Gemheart, one of the rare ones to be found in [Rattle Trail](https://github.com/jtrefry/rattle-trail).

MIT License. See [LICENSE](LICENSE). An independent project, not affiliated with Anthropic.
