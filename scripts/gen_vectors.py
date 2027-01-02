# SPDX-License-Identifier: MIT
"""Build rattle-framework-crypto's test vectors from NIST CAVP and RFC texts, plus
SHA3-256 and Keccak-256 references.

Usage: scripts/fetch_vectors.sh, or gen_vectors.py DOWNLOAD_DIR OUTPUT.

Every published value is re-derived with Python's hashlib/hmac (OpenSSL) so
a parse mistake fails here, not silently in the tests. Extra edge cases that
the standards do not cover come from the same independent reference.
"""
import hashlib, hmac, json, re, sys
from pathlib import Path

scratch = Path(sys.argv[1])
out_path = Path(sys.argv[2])
nist = scratch / "nist/shabytetestvectors"
rfc = scratch / "rfc"


def rsp(path):
    cases, cur = [], {}
    for line in path.read_text().splitlines():
        m = re.match(r"^(\w+) = (\S*)$", line.strip())
        if m:
            cur[m.group(1)] = m.group(2)
            if m.group(1) == "MD":
                cases.append(cur)
                cur = {}
    return cases


def check(cond, what):
    if not cond:
        raise SystemExit("reference mismatch: " + what)


# NIST short and long messages.
short = []
for c in rsp(nist / "SHA256ShortMsg.rsp"):
    n = int(c["Len"]) // 8
    msg = c["Msg"][: n * 2]
    check(hashlib.sha256(bytes.fromhex(msg)).hexdigest() == c["MD"], "short " + c["Len"])
    short.append((msg, c["MD"]))
check(len(short) == 65, "short count")

long_all = []
for c in rsp(nist / "SHA256LongMsg.rsp"):
    check(hashlib.sha256(bytes.fromhex(c["Msg"])).hexdigest() == c["MD"], "long " + c["Len"])
    long_all.append((c["Msg"], c["MD"]))
check(len(long_all) == 64, "long count")
picks = [0, 1, 21, 42, 62, 63]
long_some = [long_all[i] for i in picks]

# NIST Monte Carlo.
text = (nist / "SHA256Monte.rsp").read_text()
seed = re.search(r"Seed = (\w+)", text).group(1)
monte = re.findall(r"MD = (\w+)", text)
check(len(monte) == 100, "monte count")
s = bytes.fromhex(seed)
for j in range(100):
    md = [s, s, s]
    for _ in range(1000):
        md = [md[1], md[2], hashlib.sha256(md[0] + md[1] + md[2]).digest()]
    s = md[2]
    check(s.hex() == monte[j], "monte %d" % j)


# RFC 4231 HMAC-SHA-256.
def hexblock(lines, start):
    """Hex after `label` on line `start`, plus continuation lines."""
    first = lines[start].split("=", 1)[1] if "=" in lines[start] else lines[start].split(None, 1)[1]
    parts = [first]
    for line in lines[start + 1 :]:
        stripped = line.strip()
        if not re.match(r"^[0-9a-f]+(\s|$)", stripped):
            break
        parts.append(stripped)
    return "".join(re.findall(r"\b[0-9a-f]{2,}\b", " ".join(re.sub(r"\(.*?\)", "", p) for p in parts)))


lines = [l for l in (rfc / "rfc4231.txt").read_text().splitlines() if not l.startswith("\f") and "Nystrom" not in l and "RFC 4231" not in l]
cases, wide = [], []
for i, line in enumerate(lines):
    if re.match(r"^4\.\d+\.  Test Case \d", line):
        block = []
        for j in range(i + 1, len(lines)):
            if re.match(r"^4\.\d+\.  Test Case|^5\.", lines[j]):
                break
            block.append(j)
        get = lambda label: next(hexblock(lines, j) for j in block if lines[j].strip().startswith(label))
        cases.append((get("Key"), get("Data ="), get("HMAC-SHA-256 =")))
        wide.append([(bits, get("Key"), get("Data ="), get("HMAC-SHA-%d =" % bits)) for bits in (384, 512)])
check(len(cases) == 7, "rfc4231 count")
for number, (key, data, mac) in enumerate(cases, 1):
    full = hmac.new(bytes.fromhex(key), bytes.fromhex(data), "sha256").hexdigest()
    check(full.startswith(mac) and (len(mac) == 64 or number == 5), "rfc4231 case %d" % number)

# Case 5 lists only the start of the tag.
wide = [case for number, pair in enumerate(wide, 1) for case in pair if number != 5]
check(len(wide) == 12, "rfc4231 wide count")
for bits, key, data, mac in wide:
    check(hmac.new(bytes.fromhex(key), bytes.fromhex(data), "sha%d" % bits).hexdigest() == mac, "rfc4231 wide")

# RFC 5869 HKDF with SHA-256: test cases 1 to 3.
lines = [l for l in (rfc / "rfc5869.txt").read_text().splitlines()
         if l.strip() and not re.match(r"^\f|^RFC 5869|^Krawczyk", l)]
hkdf = []
for i, line in enumerate(lines):
    if re.match(r"^A\.[123]\.  Test Case", line):
        found, label = {}, None
        for text in lines[i + 1 :]:
            if re.match(r"^A\.\d", text):
                break
            m = re.match(r"^\s+(IKM|salt|info|PRK|OKM)\s+= (?:0x)?([0-9a-f]*)", text)
            more = re.match(r"^\s+(?:0x)?([0-9a-f]+)(?: \(\d+ octets\))?$", text)
            if m:
                label = m.group(1)
                found[label] = m.group(2)
            elif more and label:
                found[label] += more.group(1)
        ikm, salt, info, prk, okm = (found[k] for k in ("IKM", "salt", "info", "PRK", "OKM"))
        check(hmac.new(bytes.fromhex(salt), bytes.fromhex(ikm), "sha256").hexdigest() == prk, "rfc5869 key")
        made, block = b"", b""
        for count in range(1, 4):
            block = hmac.new(bytes.fromhex(prk), block + bytes.fromhex(info) + bytes([count]), "sha256").digest()
            made += block
        check(made.hex().startswith(okm) and len(okm) in (84, 164), "rfc5869 output")
        hkdf.append((ikm, salt, info, prk, okm))
check(len(hkdf) == 3, "rfc5869 count")

# RFC 7914 PBKDF2-HMAC-SHA-256.
t = (rfc / "rfc7914.txt").read_text()
sec = t[t.index("11.  Test Vectors for PBKDF2") :]
pb = []
for m in re.finditer(r'P="(\w+)", S="(\w+)",\s+c=(\d+), dkLen=(\d+)\) =\n((?:\s+(?:[0-9a-f]{2} ?)+\n)+)', sec):
    dk = "".join(m.group(5).split())
    p, salt, c, n = m.group(1), m.group(2), int(m.group(3)), int(m.group(4))
    check(hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), c, n).hex() == dk, "rfc7914 " + p)
    pb.append((p, salt, c, n, dk))
check(len(pb) == 2, "rfc7914 count")

# Extra edge cases from the independent reference.
sweep = hashlib.sha256()
for n in range(0, 301):
    sweep.update(hashlib.sha256(bytes((i * 31 + 7) & 0xFF for i in range(n))).digest())
sweep_digest = sweep.hexdigest()
million_a = hashlib.sha256(b"a" * 1_000_000).hexdigest()
check(million_a == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", "million a")

hm_edge = []
for klen in (0, 1, 31, 32, 63, 64, 65, 128, 200):
    for dlen in (0, 1, 55, 56, 64, 119, 120, 1000):
        key = bytes((i * 7 + klen) & 0xFF for i in range(klen))
        data = bytes((i * 13 + dlen) & 0xFF for i in range(dlen))
        hm_edge.append((klen, dlen, hmac.new(key, data, "sha256").hexdigest()))

pb_edge = []
for p, salt, c, n in [
    ("", "", 1, 32), ("password", "salt", 2, 32), ("password", "salt", 4096, 32),
    ("password", "salt", 3, 1), ("password", "salt", 3, 31), ("password", "salt", 3, 33),
    ("password", "salt", 3, 65), ("pass\0word", "sa\0lt", 4096, 16),
    ("k" * 64, "salt", 5, 40), ("k" * 65, "salt", 5, 40),
]:
    pb_edge.append((p, salt, c, n, hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), c, n).hex()))


# Keccak-256. hashlib has SHA3-256 but not the original Keccak padding, so
# this small reference sponge is checked against hashlib's SHA3-256 for every
# length from 0 to 300 bytes, and against Ethereum's published empty-input
# digest, before it produces any Keccak-256 vector.
def keccak_ref(data, pad):
    rate = 136
    lfsr = 1
    rc = []
    for _ in range(24):
        value = 0
        for j in range(7):
            if lfsr & 1:
                value ^= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ (0x71 if lfsr & 0x80 else 0)) & 0xFF
        rc.append(value)
    mask = (1 << 64) - 1
    rot = lambda v, n: ((v << n) | (v >> (64 - n))) & mask if n else v
    offsets = [[0] * 5 for _ in range(5)]
    x, y = 1, 0
    for t in range(24):
        offsets[x][y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    message = bytearray(data)
    message.append(pad)
    while len(message) % rate:
        message.append(0)
    message[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for start in range(0, len(message), rate):
        block = message[start : start + rate]
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(block[8 * i : 8 * i + 8], "little")
        for r in range(24):
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ rot(c[(x + 1) % 5], 1) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = rot(a[x][y], offsets[x][y])
            a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= rc[r]
    out = b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
    return out


def pattern(n):
    return bytes((i * 31 + 7) & 0xFF for i in range(n))


for n in range(0, 301):
    check(keccak_ref(pattern(n), 0x06) == hashlib.sha3_256(pattern(n)).digest(), "sha3 reference %d" % n)
check(keccak_ref(b"", 0x01).hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", "ethereum empty keccak")

known_msgs = [b"", b"abc", pattern(1), pattern(135), pattern(136), pattern(137), pattern(271), pattern(272), b"a" * 1000]
sha3_known = [(m.hex(), hashlib.sha3_256(m).hexdigest()) for m in known_msgs]
keccak_known = [(m.hex(), keccak_ref(m, 0x01).hex()) for m in known_msgs]
keccak_sweep = keccak_ref(b"".join(keccak_ref(pattern(n), 0x01) for n in range(301)), 0x01).hex()
sha3_sweep = keccak_ref(b"".join(hashlib.sha3_256(pattern(n)).digest() for n in range(301)), 0x01).hex()


sha3_512_sweep = hashlib.sha3_256(b"".join(hashlib.sha3_512(pattern(n)).digest() for n in range(301))).hexdigest()
shake128_sweep = hashlib.sha3_256(b"".join(hashlib.shake_128(pattern(n)).digest(168) for n in range(301))).hexdigest()
shake256_sweep = hashlib.sha3_256(b"".join(hashlib.shake_256(pattern(n)).digest(136) for n in range(301))).hexdigest()
shake128_long = hashlib.shake_128(b"abc").hexdigest(5 * 168)


# SHA-384 and SHA-512.
wide_cases, wide_sweep = {}, {}
for bits in (384, 512):
    for kind, count, chosen in (("Short", 129, range(0, 129, 4)), ("Long", 128, [0, 1, 7, 127])):
        found = []
        for c in rsp(nist / ("SHA%d%sMsg.rsp" % (bits, kind))):
            msg = c["Msg"][: int(c["Len"]) // 8 * 2]
            check(hashlib.new("sha%d" % bits, bytes.fromhex(msg)).hexdigest() == c["MD"], "sha%d %s" % (bits, c["Len"]))
            found.append((msg, c["MD"]))
        check(len(found) == count, "sha%d count" % bits)
        wide_cases[bits, kind] = [found[i] for i in chosen]
    digests = b"".join(hashlib.new("sha%d" % bits, pattern(n)).digest() for n in range(301))
    wide_sweep[bits] = hashlib.new("sha%d" % bits, digests).hexdigest()


# Poly1305 with Python's whole numbers, checked against RFC 8439, section
# 2.5.2. Zeros follow the data here, as RFC 8439 does when it encrypts.
def poly1305(key, data, pad):
    r = int.from_bytes(key[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    total = 0
    for at in range(0, len(data), 16):
        block = data[at : at + 16]
        block = block.ljust(16, b"\0") + b"\x01" if pad else block + b"\x01"
        total = (total + int.from_bytes(block, "little")) * r % (2**130 - 5)
    return ((total + int.from_bytes(key[16:], "little")) % 2**128).to_bytes(16, "little")


check(poly1305(bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"),
               b"Cryptographic Forum Research Group", False).hex() == "a8061dc1305136c6c22b8baf0c0127a9", "rfc8439")
poly = []
for r in ("00" * 16, "02" + "00" * 15, "01" + "00" * 15, "ff" * 16, "fb" * 16, "00" * 8 + "04" + "00" * 7,
          "01" + "00" * 7 + "04" + "00" * 7, hashlib.sha256(b"r").hexdigest()[:32]):
    for pad in ("00" * 16, "ff" * 16, hashlib.sha256(b"pad").hexdigest()[:32]):
        for data in ("", "ff" * 16, "fb" + "ff" * 15, "fa" + "ff" * 15, "fd" + "ff" * 15, "ff" * 48, "ff" * 16 + "f0" + "ff" * 15 + "11" + "00" * 15,
                     "ff" * 16 + "fbfefefefefefefefefefefefefefefe" + "01" * 16, "ff" * 1024, pattern(301).hex(),
                     "e33594d7505e43b900000000000000003394d7505e4379cd01000000000000000000000000000000000000000000000001000000000000000000000000000000"):
            poly.append((r + pad, data, poly1305(bytes.fromhex(r + pad), bytes.fromhex(data), True).hex()))


# ECDSA on secp256k1. This plain reference signs with RFC 6979 nonces. It is
# checked against a widely published signature before it makes any vector.
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def ec_add(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        k = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        k = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (k * k - a[0] - b[0]) % P
    return x, (k * (a[0] - x) - a[1]) % P


def ec_mul(k, point):
    out = None
    while k:
        if k & 1:
            out = ec_add(out, point)
        point = ec_add(point, point)
        k >>= 1
    return out


def ec_sign(d, digest):
    z = int.from_bytes(digest, "big") % N
    seed = d.to_bytes(32, "big") + z.to_bytes(32, "big")
    k, v = bytes(32), b"\x01" * 32
    for step in (b"\x00", b"\x01"):
        k = hmac.new(k, v + step + seed, "sha256").digest()
        v = hmac.new(k, v, "sha256").digest()
    v = hmac.new(k, v, "sha256").digest()
    nonce = int.from_bytes(v, "big")
    check(0 < nonce < N, "nonce range")
    x, y = ec_mul(nonce, G)
    check(x < N, "r range")
    s = pow(nonce, -1, N) * (z + x * d) % N
    odd = y & 1
    if s > N // 2:
        s, odd = N - s, odd ^ 1
    return (x.to_bytes(32, "big") + s.to_bytes(32, "big")).hex(), odd


check(ec_sign(1, hashlib.sha256(b"Satoshi Nakamoto").digest())[0] ==
      "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8"
      "2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5", "published rfc6979 signature")
ecdsa_sign = []
digests = [b"\x00" * 32, b"\xff" * 32, N.to_bytes(32, "big"), (N - 1).to_bytes(32, "big")]
keys = [1, 2, N - 1, N // 2, 2**128, 2**255 + 19]
for i in range(24):
    d = keys[i] if i < len(keys) else int.from_bytes(hashlib.sha256(b"key %d" % i).digest(), "big") % N
    digest = digests[i % 6] if i % 6 < 4 else hashlib.sha256(b"message %d" % i).digest()
    x, y = ec_mul(d, G)
    signature, odd = ec_sign(d, digest)
    ecdsa_sign.append((d.to_bytes(32, "big").hex(), digest.hex(),
                       (x.to_bytes(32, "big") + y.to_bytes(32, "big")).hex(), signature, odd))
check({odd for *_, odd in ecdsa_sign} == {0, 1}, "both recovery bits")

# Wycheproof's 64-byte signatures. A valid one must recover to its key with
# one of the two recovery bits, and an invalid one with neither. Left out: a
# signature whose nonce point has `x >= N`, which Ethereum cannot express.
wycheproof = []
for group in json.loads((scratch / "wycheproof.json").read_text())["testGroups"]:
    public = group["publicKey"]["uncompressed"]
    check(public.startswith("04") and len(public) == 130, "wycheproof key")
    for t in group["tests"]:
        valid = t["result"] == "valid"
        if valid:
            r, s = int(t["sig"][:64], 16), int(t["sig"][64:], 16)
            z = int.from_bytes(hashlib.sha256(bytes.fromhex(t["msg"])).digest(), "big")
            q = (int(public[2:66], 16), int(public[66:], 16))
            w = pow(s, -1, N)
            point = ec_add(ec_mul(z * w % N, G), ec_mul(r * w % N, q))
            check(point is not None and point[0] % N == r, "wycheproof %d" % t["tcId"])
            if point[0] >= N:
                continue
        wycheproof.append((public[2:], t["msg"], t["sig"], valid))
check(len(wycheproof) > 200, "wycheproof count")

# Wycheproof's P-256 signatures, in DER. The valid ones are checked again
# here with their own plain curve arithmetic.
P2 = 2**256 - 2**224 + 2**192 + 2**96 - 1
N2 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G2 = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
      0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def p256_add(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % P2 == 0:
            return None
        k = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P2) % P2
    else:
        k = (b[1] - a[1]) * pow(b[0] - a[0], -1, P2) % P2
    x = (k * k - a[0] - b[0]) % P2
    return x, (k * (a[0] - x) - a[1]) % P2


def p256_mul(k, point):
    out = None
    while k:
        if k & 1:
            out = p256_add(out, point)
        point = p256_add(point, point)
        k >>= 1
    return out


p256 = []
for group in json.loads((scratch / "p256.json").read_text())["testGroups"]:
    public = group["publicKey"]["uncompressed"]
    check(public.startswith("04") and len(public) == 130, "p256 key")
    check(group["sha"] == "SHA-256", "p256 hash")
    for t in group["tests"]:
        check(t["result"] in ("valid", "invalid"), "p256 result")
        valid = t["result"] == "valid"
        if valid:
            sig = bytes.fromhex(t["sig"])
            split = 4 + sig[3]
            r = int.from_bytes(sig[4:split], "big")
            s = int.from_bytes(sig[split + 2:], "big")
            z = int.from_bytes(hashlib.sha256(bytes.fromhex(t["msg"])).digest(), "big")
            q = (int(public[2:66], 16), int(public[66:], 16))
            i = pow(s, -1, N2)
            point = p256_add(p256_mul(z * i % N2, G2), p256_mul(r * i % N2, q))
            check(point is not None and point[0] % N2 == r, "p256 %d" % t["tcId"])
        p256.append((public[2:], t["msg"], t["sig"], valid))
check(len(p256) > 400, "p256 count")


def lit(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("\0", "\\0") + '"'


o = []
w = o.append
w("// SPDX-License-Identifier: MIT")
w("")
w("//! Test vectors. Generated by scripts/fetch_vectors.sh from NIST CAVP")
w("//! (shabytetestvectors.zip), RFC 4231, and RFC 7914, each re-checked")
w("//! against Python's hashlib and hmac. Edge cases come from that reference.")
w("//! SHA3-256 values come from hashlib, and Keccak-256 values from a reference")
w("//! sponge checked against hashlib's SHA3-256 and Ethereum's empty digest.")
w("")
w("/// NIST SHA256ShortMsg.rsp: message hex, digest hex. Lengths 0 to 64 bytes.")
w("pub(crate) const SHORT_MSG: [(&str, &str); %d] = [" % len(short))
for m, d in short:
    w("    (%s, %s)," % (lit(m), lit(d)))
w("];")
w("")
w("/// A sample of NIST SHA256LongMsg.rsp: entries %s of 64." % ", ".join(map(str, picks)))
w("pub(crate) const LONG_MSG: [(&str, &str); %d] = [" % len(long_some))
for m, d in long_some:
    w("    (%s, %s)," % (lit(m), lit(d)))
w("];")
w("")
w("/// NIST SHA256Monte.rsp seed and its 100 checkpoints.")
w("pub(crate) const MONTE_SEED: &str = %s;" % lit(seed))
w("pub(crate) const MONTE: [&str; 100] = [")
for d in monte:
    w("    %s," % lit(d))
w("];")
w("")
w("/// SHA-256 of 1,000,000 bytes of `a`.")
w("pub(crate) const MILLION_A: &str = %s;" % lit(million_a))
w("")
w("/// SHA-256 over the digests of messages of 0 to 300 bytes, where byte `i`")
w("/// is `(i * 31 + 7) & 0xff`. Covers every padding boundary.")
w("pub(crate) const LENGTH_SWEEP: &str = %s;" % lit(sweep_digest))
w("")
w("/// RFC 4231 test cases 1 to 7: key hex, data hex, HMAC-SHA-256 hex.")
w("/// Case 5 lists only the first 128 bits.")
w("pub(crate) const RFC4231: [(&str, &str, &str); 7] = [")
for k, d, m in cases:
    w("    (%s, %s, %s)," % (lit(k), lit(d), lit(m)))
w("];")
w("")
w("/// HMAC-SHA-256 edge cases: key length, data length, tag hex. Key byte `i`")
w("/// is `(i * 7 + key_len) & 0xff`, data byte `i` is `(i * 13 + data_len) & 0xff`.")
w("pub(crate) const HMAC_EDGE: [(usize, usize, &str); %d] = [" % len(hm_edge))
for k, d, m in hm_edge:
    w("    (%d, %d, %s)," % (k, d, lit(m)))
w("];")
w("")
w("/// PBKDF2-HMAC-SHA-256: password, salt, rounds, output length, output hex.")
w("/// The first two are RFC 7914 section 11.")
w("pub(crate) const PBKDF2: [(&str, &str, u32, usize, &str); %d] = [" % (len(pb) + len(pb_edge)))
for p, salt, c, n, dk in pb + pb_edge:
    w("    (%s, %s, %d, %d, %s)," % (lit(p), lit(salt), c, n, lit(dk)))
w("];")
w("")
w("/// SHA3-256 from Python's hashlib (OpenSSL): message hex, digest hex. Checks")
w("/// the Keccak sponge with FIPS 202 padding.")
w("pub(crate) const SHA3_256_KNOWN: [(&str, &str); %d] = [" % len(sha3_known))
for m, d in sha3_known:
    w("    (%s, %s)," % (lit(m), lit(d)))
w("];")
w("")
w("/// Keccak-256 (Ethereum): message hex, digest hex. From a reference sponge")
w("/// that matches hashlib's SHA3-256 at every length from 0 to 300 bytes and")
w("/// Ethereum's empty-input digest.")
w("pub(crate) const KECCAK256_KNOWN: [(&str, &str); %d] = [" % len(keccak_known))
for m, d in keccak_known:
    w("    (%s, %s)," % (lit(m), lit(d)))
w("];")
w("")
w("/// Keccak-256 over the Keccak-256 digests of the 0 to 300 byte pattern")
w("/// messages, and over their SHA3-256 digests.")
w("pub(crate) const KECCAK256_SWEEP: &str = %s;" % lit(keccak_sweep))
w("pub(crate) const SHA3_256_SWEEP: &str = %s;" % lit(sha3_sweep))
w("")
w("/// SHA3-256 over what the other sponges give for the 0 to 300 byte pattern")
w("/// messages: SHA3-512's digests, and a block of each SHAKE's output.")
w("pub(crate) const SHA3_512_SWEEP: &str = %s;" % lit(sha3_512_sweep))
w("pub(crate) const SHAKE128_SWEEP: &str = %s;" % lit(shake128_sweep))
w("pub(crate) const SHAKE256_SWEEP: &str = %s;" % lit(shake256_sweep))
w("")
w("/// Five blocks of SHAKE128's output for `abc`.")
w("pub(crate) const SHAKE128_LONG: &str = %s;" % lit(shake128_long))
w("")
w("/// Poly1305 from the script's reference: key, data, tag.")
w("pub(crate) const POLY1305: [(&str, &str, &str); %d] = [" % len(poly))
for k, d, m in poly:
    w("    (%s, %s, %s)," % (lit(k), lit(d), lit(m)))
w("];")
w("")
w("/// RFC 4231 with the other hashes, without case 5: hash, key, data, tag.")
w("pub(crate) const RFC4231_WIDE: [(u32, &str, &str, &str); %d] = [" % len(wide))
for bits, k, d, m in wide:
    w("    (%d, %s, %s, %s)," % (bits, lit(k), lit(d), lit(m)))
w("];")
w("")
w("/// RFC 5869 test cases 1 to 3: secret, salt, info, key, output.")
w("pub(crate) const RFC5869: [(&str, &str, &str, &str, &str); 3] = [")
for row in hkdf:
    w("    (%s)," % ", ".join(map(lit, row)))
w("];")
w("")
for bits in (384, 512):
    w("/// A sample of NIST SHA%dShortMsg.rsp and SHA%dLongMsg.rsp." % (bits, bits))
    for kind in ("Short", "Long"):
        rows = wide_cases[bits, kind]
        w("pub(crate) const SHA%d_%s_MSG: [(&str, &str); %d] = [" % (bits, kind.upper(), len(rows)))
        for m, d in rows:
            w("    (%s, %s)," % (lit(m), lit(d)))
        w("];")
    w("")
    w("/// SHA-%d over the SHA-%d digests of the 0 to 300 byte pattern messages." % (bits, bits))
    w("pub(crate) const SHA%d_SWEEP: &str = %s;" % (bits, lit(wide_sweep[bits])))
    w("")
w("/// secp256k1 private key, hash, public key, signature, and odd bit, from the")
w("/// script's reference signer.")
w("pub(crate) const ECDSA_SIGN: [(&str, &str, &str, &str, bool); %d] = [" % len(ecdsa_sign))
for d, z, q, sig, odd in ecdsa_sign:
    w("    (%s, %s, %s, %s, %s)," % (lit(d), lit(z), lit(q), lit(sig), "true" if odd else "false"))
w("];")
w("")
w("/// Wycheproof ecdsa_secp256k1_sha256_p1363: public key, message, signature,")
w("/// and whether it is valid.")
w("pub(crate) const ECDSA_WYCHEPROOF: [(&str, &str, &str, bool); %d] = [" % len(wycheproof))
for q, m, sig, valid in wycheproof:
    w("    (%s, %s, %s, %s)," % (lit(q), lit(m), lit(sig), "true" if valid else "false"))
w("];")
w("")
w("/// Wycheproof ecdsa_secp256r1_sha256: public key, message, DER signature, and")
w("/// whether it is valid.")
w("pub(crate) const P256_WYCHEPROOF: [(&str, &str, &str, bool); %d] = [" % len(p256))
for q, m, sig, valid in p256:
    w("    (%s, %s, %s, %s)," % (lit(q), lit(m), lit(sig), "true" if valid else "false"))
w("];")
out_path.write_text("\n".join(o) + "\n")
print("ok", len(short), len(long_some), len(monte), len(cases), len(hm_edge), len(pb) + len(pb_edge), out_path.stat().st_size)
