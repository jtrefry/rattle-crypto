# Agent notes

- **Before you change anything, read the [framework goals](https://github.com/jtrefry/rattle-framework/blob/main/docs/goals.md) and [how the libraries fit together](https://github.com/jtrefry/rattle-framework/blob/main/docs/dependencies.md).** If a change works against them, stop and raise it. The [rules for every library](https://github.com/jtrefry/rattle-framework/blob/main/AGENTS.md) are there too.
- This is a security library. Every change needs a reason and a test that fails without it. Review the whole diff before merging; an agent may do that review.
- Develop on the Linux VM. Build and run there.
- Work on a branch. Commit and push only when asked.
- One change at a time.
- Follow RustCrypto's `sha2`, `hmac`, and `pbkdf2` as the design guide. Credit ported code in the file header and in `NOTICE`.
- Keep this library minimal: only primitives that Rattle libraries or apps use.
- No branches or table lookups on secret data. Compare secrets with `ct_eq`. Wipe secret buffers.
- Keep the library proved. Do not add `proved = False` targets.
- Test against published vectors. Regenerate `src/vectors.rt` with `scripts/gen_vectors.py`, which re-checks each one against Python's hashlib.
- Use the Rust dialect and Bazel. Start each file with `SPDX-License-Identifier: MIT`. Put no copyright notice of our own on anything, and keep every notice of an outside project.
- `ct_eq` is proved to be `true` exactly when both sides hold the same bytes. A function that says yes or no about a secret needs a contract for both answers.
- `zeroize` is proved to set every byte to zero. Its rule is `zeroed` in `specs/Lib.antt`, and the proof is in `proofs/Wiping.antt`.
- Put a test-only constant inside the `tests` module. Couplet skips the whole library if `#[cfg(test)]` is on anything but a module.
- A change is done when `bazel test` passes and `scripts/mutate.sh` catches every mutant. CI runs both. If you change a line that the script looks for, it says `NOT APPLIED`: change the script too.
- Point the README at [rattle-framework-api](https://github.com/jtrefry/rattle-framework-api).
- Local Bazel builds use sibling clones under the parent folder. Publish with a git tag.
