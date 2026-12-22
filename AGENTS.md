# Agent notes

- This is a security library. Every change needs a reason and a test that fails without it. Review the whole diff before merging; an agent may do that review.
- Develop on the Linux VM. Build and run there.
- Work on a branch. Commit and push only when asked.
- One change at a time.
- Follow RustCrypto's `sha2`, `hmac`, and `pbkdf2` as the design guide. Credit ported code in the file header and in `NOTICE`.
- Keep this library minimal: only primitives that Rattle libraries or apps use.
- No branches or table lookups on secret data. Compare secrets with `ct_eq`. Wipe secret buffers.
- Keep the library proved. Do not add `proved = False` targets.
- Test against published vectors. Regenerate `src/vectors.rt` with `scripts/gen_vectors.py`, which re-checks each one against Python's hashlib.
- Use the Rust dialect, Bazel, and MIT headers: copyright 2026 James Trefry.
- A change is done when `bazel test` passes and `scripts/mutate.sh` catches every mutant.
- Point the README at [rattle-tiny-api](https://github.com/jtrefry/rattle-tiny-api).
- Local Bazel builds use sibling clones under the parent folder. Publish with a git tag.
