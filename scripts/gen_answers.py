# SPDX-License-Identifier: MIT
"""Write src/answers/*.txt: official test values, one case on each line.

Usage: scripts/fetch_vectors.sh, or gen_answers.py DOWNLOAD_DIR OUTPUT_DIR.

They come from Wycheproof (Apache-2.0) and from NIST's ACVP server, which are
named in NOTICE. A field is hex, or "-" if it is empty. The last field of most
lines is 1 if the standard allows the case and 0 if it doesn't.

What this script can work out again with Python's own hashlib and hmac, it
does, so that a mistake in reading a file fails here and not silently in a
test.
"""
import hashlib, hmac, json, re, sys
from pathlib import Path

downloads, out_dir = Path(sys.argv[1]), Path(sys.argv[2])
out_dir.mkdir(parents=True, exist_ok=True)


def check(cond, what):
    if not cond:
        raise SystemExit("unexpected: " + what)


def groups(name):
    return json.loads((downloads / "wycheproof" / (name + "_test.json")).read_text())["testGroups"]


def acvp(name):
    return json.loads((downloads / "acvp" / (name + ".json")).read_text())["testGroups"]


def write(name, rows, least):
    check(len(rows) >= least, "%s has %d cases" % (name, len(rows)))
    for row in rows:
        check(len(row) == len(rows[0]), name)
    lines = [" ".join((str(field) or "-").lower() for field in row) for row in rows]
    (out_dir / (name + ".txt")).write_text("\n".join(lines) + "\n")
    print(name, len(rows))


def valid(test):
    check(test["result"] in ("valid", "invalid"), test["result"])
    return int(test["result"] == "valid")


# HMAC with whole tags, and HKDF.
rows = []
for bits in (256, 384, 512):
    for group in groups("hmac_sha%d" % bits):
        if group["tagSize"] != bits:
            continue
        for t in group["tests"]:
            tag = hmac.new(bytes.fromhex(t["key"]), bytes.fromhex(t["msg"]), "sha%d" % bits).hexdigest()
            check((tag == t["tag"]) == bool(valid(t)), "hmac")
            rows.append((bits, t["key"], t["msg"], t["tag"], valid(t)))
write("hmac", rows, 250)

rows = []
for bits in (256, 384, 512):
    for group in groups("hkdf_sha%d" % bits):
        for t in group["tests"]:
            if valid(t):
                name, size = "sha%d" % bits, t["size"]
                key = hmac.new(bytes.fromhex(t["salt"]) or bytes(bits // 8), bytes.fromhex(t["ikm"]), name).digest()
                made, block, count = b"", b"", 1
                while len(made) < size:
                    block = hmac.new(key, block + bytes.fromhex(t["info"]) + bytes([count]), name).digest()
                    made, count = made + block, count + 1
                check(made[:size].hex() == t["okm"], "hkdf")
            else:
                check(t["size"] > 255 * bits // 8, "hkdf size")
            rows.append((bits, t["ikm"], t["salt"], t["info"], "%08x" % t["size"], t["okm"], valid(t)))
write("hkdf", rows, 200)

# ML-KEM-768. NIST's values, then Wycheproof's.
KEM = "ML-KEM-768"
made = [g for g in acvp("keygen") if g["parameterSet"] == KEM]
rows = [(t["d"] + t["z"], t["ek"], t["dk"]) for g in made for t in g["tests"]]
check(len(rows) == 25, "ACVP key generation")
for g in groups("mlkem_768_keygen_seed"):
    rows += [(t["seed"], t["ek"], t["dk"]) for t in g["tests"] if valid(t)]
for seed, ek, dk in rows:
    ek, dk = ek.lower(), dk.lower()
    check(dk[2304:4672] == ek and dk[4672:4736] == hashlib.sha3_256(bytes.fromhex(ek)).hexdigest(), "private key")
    check(dk[4736:] == seed.lower()[64:], "private key's end")
# The whole private key is long, and its middle is the public key.
write("mlkem_keys", [(seed, ek, dk[:2304]) for seed, ek, dk in rows], 125)

rows = []
for g in acvp("encapdecap"):
    if g["parameterSet"] == KEM and g["function"] == "encapsulation":
        rows += [(t["m"], t["ek"], t["c"], t["k"], 1) for t in g["tests"]]
check(len(rows) == 25, "ACVP encapsulation")
for g in groups("mlkem_768_encaps"):
    rows += [(t["m"], t["ek"], t["c"], t["K"], valid(t)) for t in g["tests"]]
write("mlkem_encapsulate", rows, 200)

rows = []
for g in acvp("encapdecap"):
    if g["parameterSet"] == KEM and g["function"] == "encapsulationKeyCheck":
        rows += [(t["ek"], int(t["testPassed"])) for t in g["tests"]]
check({ok for _, ok in rows} == {0, 1}, "both kinds of public key")
write("mlkem_public_keys", rows, 10)

# These name a seed.
rows = [(t["seed"], t["c"], t["K"], valid(t)) for g in groups("mlkem_768") for t in g["tests"]]
write("mlkem_open", rows, 150)

# These name a private key that was made already.
rows = []
for g in acvp("encapdecap"):
    if g["parameterSet"] == KEM and g["function"] == "decapsulation":
        rows += [(t["dk"], t["c"], t["k"]) for t in g["tests"]]
write("mlkem_open_expanded", rows, 10)

# X25519. A shared secret of zeros has to be refused (RFC 8446, 7.4.2).
rows = []
for g in groups("x25519"):
    for t in g["tests"]:
        check(t["result"] in ("valid", "acceptable"), "x25519")
        rows.append((t["private"], t["public"], t["shared"], int(t["shared"] != "00" * 32)))
check({ok for *_, ok in rows} == {0, 1}, "both kinds of x25519 result")
write("x25519", rows, 500)

# Encryption. TLS has 12-byte nonces and 16-byte tags only.
for name, keys in (("aes_gcm", (128, 256)), ("chacha20_poly1305", (256,))):
    rows = []
    for g in groups(name):
        if g["ivSize"] == 96 and g["tagSize"] == 128 and g["keySize"] in keys:
            rows += [(t["key"], t["iv"], t["aad"], t["msg"], t["ct"], t["tag"], valid(t)) for t in g["tests"]]
    write(name, rows, 130)

# A P-256 key exchange. TLS has uncompressed points only.
rows = []
for g in groups("ecdh_secp256r1_ecpoint"):
    for t in g["tests"]:
        private = int(t["private"], 16)
        check(private < 2**256, "p256 private key")
        good = t["result"] == "valid" and len(t["public"]) == 130
        rows.append(("%064x" % private, t["public"], t["shared"] if good else "", int(good)))
write("p256_ecdh", rows, 300)

# Signatures. A line that starts with "key" holds for the lines after it.
def ecdsa(name, hashes, size):
    rows = []
    for bits in hashes:
        for g in groups(name + "_sha%d" % bits):
            public = g["publicKey"]["uncompressed"]
            check(len(public) == 2 + 4 * size, name)
            rows += [(bits, public, t["msg"], t["sig"], valid(t)) for t in g["tests"]]
    return rows


write("ecdsa_p384", ecdsa("ecdsa_secp384r1", (256, 384, 512), 48), 1400)
write("ecdsa_p256_sha512", ecdsa("ecdsa_secp256r1", (512,), 32), 400)


def rsa(name, bits, every):
    """All the valid cases, and one in `every` of the others."""
    rows = []
    for g in groups(name):
        key = g["publicKey"]
        for number, t in enumerate(g["tests"]):
            # "Acceptable" ones leave out a NULL that the standard asks for.
            good = t["result"] == "valid"
            if good or number % every == 0 or t["result"] == "acceptable":
                rows.append((bits, key["modulus"], key["publicExponent"], t["msg"], t["sig"], int(good)))
    return rows


rows = []
for size in (2048, 3072, 4096, 8192):
    for bits in (256, 384, 512):
        every = 1 if (size, bits) == (2048, 256) else 8 if size < 8192 else 25
        rows += rsa("rsa_signature_%d_sha%d" % (size, bits), bits, every)
write("rsa_pkcs1", rows, 400)

rows = []
for size, bits in ((2048, 256), (2048, 384), (3072, 256), (4096, 256), (4096, 384), (4096, 512)):
    rows += rsa("rsa_pss_%d_sha%d_mgf1_%d" % (size, bits, bits // 8), bits, 1 if size == 2048 else 3)
# TLS has salts that are as long as the hash, and one hash for both uses.
for g in groups("rsa_pss_misc_params"):
    bits = int(g["sha"][4:])
    if bits in (256, 384, 512) and g["sha"] == g["mgfSha"]:
        for t in g["tests"]:
            good = t["result"] == "valid" and g["sLen"] == bits // 8
            rows.append((bits, g["publicKey"]["modulus"], g["publicKey"]["publicExponent"], t["msg"], t["sig"], int(good)))
write("rsa_pss", rows, 300)
