# Copyright 2026 James Trefry
# SPDX-License-Identifier: MIT
"""Build rattle-crypto's test vectors from NIST CAVP and RFC texts, plus
SHA3-256 and Keccak-256 references.

Usage: scripts/fetch_vectors.sh, or gen_vectors.py DOWNLOAD_DIR OUTPUT.

Every published value is re-derived with Python's hashlib/hmac (OpenSSL) so
a parse mistake fails here, not silently in the tests. Extra edge cases that
the standards do not cover come from the same independent reference.
"""
import hashlib, hmac, re, sys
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
cases = []
for i, line in enumerate(lines):
    if re.match(r"^4\.\d+\.  Test Case \d", line):
        block = []
        for j in range(i + 1, len(lines)):
            if re.match(r"^4\.\d+\.  Test Case|^5\.", lines[j]):
                break
            block.append(j)
        get = lambda label: next(hexblock(lines, j) for j in block if lines[j].strip().startswith(label))
        cases.append((get("Key"), get("Data ="), get("HMAC-SHA-256 =")))
check(len(cases) == 7, "rfc4231 count")
for number, (key, data, mac) in enumerate(cases, 1):
    full = hmac.new(bytes.fromhex(key), bytes.fromhex(data), "sha256").hexdigest()
    check(full.startswith(mac) and (len(mac) == 64 or number == 5), "rfc4231 case %d" % number)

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


def lit(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("\0", "\\0") + '"'


o = []
w = o.append
w("// Copyright 2026 James Trefry")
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
out_path.write_text("\n".join(o) + "\n")
print("ok", len(short), len(long_some), len(monte), len(cases), len(hm_edge), len(pb) + len(pb_edge), out_path.stat().st_size)
