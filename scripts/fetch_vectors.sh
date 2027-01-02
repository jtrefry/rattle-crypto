#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Download the published test vectors, check their hashes, and regenerate
# src/vectors.rt and src/answers. Run from the repo root.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/nist" "$work/rfc"
curl -sfL -o "$work/nist/shs.zip" \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip
for n in 4231 5869 7914; do
  curl -sfL -o "$work/rfc/rfc$n.txt" "https://www.rfc-editor.org/rfc/rfc$n.txt"
done
curl -sfL -o "$work/wycheproof.json" \
  https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/ecdsa_secp256k1_sha256_p1363_test.json
curl -sfL -o "$work/p256.json" \
  https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/ecdsa_secp256r1_sha256_test.json
(cd "$work" && sha256sum -c) <<'SUMS'
929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8  nist/shs.zip
72178527ce93500e730bc8eb182b857e583096d652b64ece0879c52ba1df973b  rfc/rfc4231.txt
7a40eb3835b35fc947eb12a2ed614db079d43b26e50dbc537c31fba16397089c  rfc/rfc5869.txt
df55932f8b6a5d271f36a634d91a25903724e189ba6c120bf7257cd47f10b197  rfc/rfc7914.txt
7a339efc7134fb2495cd32afdbd692e0f86427d3c24e9073f6a7d858bb8788d2  wycheproof.json
182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332  p256.json
SUMS
(cd "$work/nist" && unzip -q shs.zip)

# The files that scripts/answers.sha256 names.
mkdir -p "$work/wycheproof" "$work/acvp"
sed -n 's|.* wycheproof/||p' scripts/answers.sha256 | xargs -P 8 -I{} curl -sfL -o "$work/wycheproof/{}" \
  https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/{}
acvp=https://raw.githubusercontent.com/usnistgov/ACVP-Server/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files
curl -sfL -o "$work/acvp/keygen.json" "$acvp/ML-KEM-keyGen-FIPS203/internalProjection.json"
curl -sfL -o "$work/acvp/encapdecap.json" "$acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json"
sums=$PWD/scripts/answers.sha256
(cd "$work" && sha256sum -c --quiet "$sums")
python3 -I scripts/gen_answers.py "$work" src/answers
python3 -I scripts/gen_vectors.py "$work" src/vectors.rt
