# Copyright 2026 James Trefry
# SPDX-License-Identifier: MIT
"""Build rattle-crypto's test vectors from NIST CAVP and RFC texts.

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
out_path.write_text("\n".join(o) + "\n")
print("ok", len(short), len(long_some), len(monte), len(cases), len(hm_edge), len(pb) + len(pb_edge), out_path.stat().st_size)
