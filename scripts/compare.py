#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compare this library with OpenSSL on random inputs, and on inputs near the edges.

Usage: scripts/compare.py ANSWER LIBCRYPTO [ROUNDS] [SEED]

ANSWER is the program `bazel build //tests/compare:answer` makes, and LIBCRYPTO
is the libcrypto.so of OpenSSL 3.5 or later, which has ML-KEM. Each round asks
about 100 questions. It prints every difference, and fails if there is one.
"""
import ctypes, hashlib, hmac, os, random, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from ctypes import byref, c_char_p, c_int, c_size_t, c_uint, c_void_p, create_string_buffer

program, library = sys.argv[1], sys.argv[2]
rounds = int(sys.argv[3]) if len(sys.argv) > 3 else 100
seed = int(sys.argv[4]) if len(sys.argv) > 4 else random.SystemRandom().randrange(2**32)
rng = random.Random(seed)
ssl = ctypes.CDLL(library)
for name in ("EVP_CIPHER_fetch EVP_MD_fetch EVP_CIPHER_CTX_new EVP_MD_CTX_new EVP_PKEY_new_raw_private_key_ex "
             "EVP_PKEY_new_raw_public_key_ex EVP_PKEY_CTX_new EVP_PKEY_CTX_new_from_name EVP_PKEY_new "
             "d2i_AutoPrivateKey EVP_PKEY_Q_keygen BN_new").split():
    getattr(ssl, name).restype = c_void_p
NAMES = ["SHA256", "SHA384", "SHA512"]
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def must(result):
    if result is None or result <= 0:
        raise SystemExit("OpenSSL refused something it should not")
    return result


def some(length):
    """Random bytes, which are sometimes long runs of zeros and ones. Mistakes
    with carries hide behind those."""
    kind = rng.randrange(6)
    if kind == 0:
        return bytes(rng.choice((0, 0xFF)) for _ in range(length))
    if kind == 1:
        out = bytearray()
        while len(out) < length:
            out += bytes([rng.choice((0, 0xFF, 0x80, 1, 0x7F))]) * rng.randrange(1, 17)
        return bytes(out[:length])
    return rng.randbytes(length)


def text():
    return some(rng.choice((0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, rng.randrange(700))))


# ---- OpenSSL's answers

def cipher(name, key, nonce, extra, data):
    ctx, done = c_void_p(ssl.EVP_CIPHER_CTX_new()), c_int()
    must(ssl.EVP_EncryptInit_ex(ctx, c_void_p(ssl.EVP_CIPHER_fetch(None, name, None)), None, key, nonce))
    must(ssl.EVP_EncryptUpdate(ctx, None, byref(done), extra, len(extra)))
    out, tag = create_string_buffer(len(data) + 32), create_string_buffer(16)
    must(ssl.EVP_EncryptUpdate(ctx, out, byref(done), data, len(data)))
    must(ssl.EVP_EncryptFinal_ex(ctx, create_string_buffer(32), byref(c_int())))
    must(ssl.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, tag))
    ssl.EVP_CIPHER_CTX_free(ctx)
    return out.raw[:len(data)] + tag.raw


def derive(key, peer):
    ctx, size = c_void_p(ssl.EVP_PKEY_CTX_new(key, None)), c_size_t(64)
    must(ssl.EVP_PKEY_derive_init(ctx))
    out = create_string_buffer(64)
    fine = ssl.EVP_PKEY_derive_set_peer(ctx, peer) > 0 and ssl.EVP_PKEY_derive(ctx, out, byref(size)) > 0
    ssl.EVP_PKEY_CTX_free(ctx)
    return out.raw[:size.value] if fine else None


def x25519(private, public):
    key = c_void_p(must(ssl.EVP_PKEY_new_raw_private_key_ex(None, b"X25519", None, private, c_size_t(32))))
    peer = c_void_p(must(ssl.EVP_PKEY_new_raw_public_key_ex(None, b"X25519", None, public, c_size_t(32))))
    own, size = create_string_buffer(32), c_size_t(32)
    must(ssl.EVP_PKEY_get_raw_public_key(key, own, byref(size)))
    return own.raw, derive(key, peer)


def octets(key, name):
    out, size = create_string_buffer(4096), c_size_t(4096)
    must(ssl.EVP_PKEY_get_octet_string_param(key, name, out, c_size_t(4096), byref(size)))
    return out.raw[:size.value]


def number(key, name):
    bn, out = c_void_p(), create_string_buffer(2048)
    must(ssl.EVP_PKEY_get_bn_param(key, name, byref(bn)))
    size = ssl.BN_bn2bin(bn, out)
    return out.raw[:size]


def ec_key(curve, private):
    oid = bytes.fromhex("06082a8648ce3d030107" if curve == 0 else "06052b81040022")
    body = b"\x02\x01\x01\x04" + bytes([len(private)]) + private + b"\xa0" + bytes([len(oid)]) + oid
    der = b"\x30" + bytes([len(body)]) + body
    return c_void_p(must(ssl.d2i_AutoPrivateKey(None, byref(c_char_p(der)), ctypes.c_long(len(der)))))


def sign(key, hash, message, pss=False):
    ctx, pctx, size = c_void_p(ssl.EVP_MD_CTX_new()), c_void_p(), c_size_t(2048)
    must(ssl.EVP_DigestSignInit_ex(ctx, byref(pctx), NAMES[hash].encode(), None, None, key, None))
    if pss:
        must(ssl.EVP_PKEY_CTX_set_rsa_padding(pctx, 6))
        must(ssl.EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, -1))
    out = create_string_buffer(2048)
    must(ssl.EVP_DigestSign(ctx, out, byref(size), message, c_size_t(len(message))))
    ssl.EVP_MD_CTX_free(ctx)
    return out.raw[:size.value]


def verify(key, hash, message, signature, pss=False):
    ctx, pctx = c_void_p(ssl.EVP_MD_CTX_new()), c_void_p()
    must(ssl.EVP_DigestVerifyInit_ex(ctx, byref(pctx), NAMES[hash].encode(), None, None, key, None))
    if pss:
        must(ssl.EVP_PKEY_CTX_set_rsa_padding(pctx, 6))
        must(ssl.EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, -1))
    good = ssl.EVP_DigestVerify(ctx, signature, c_size_t(len(signature)), message, c_size_t(len(message))) == 1
    ssl.EVP_MD_CTX_free(ctx)
    return good


class Param(ctypes.Structure):
    _fields_ = [("key", c_char_p), ("type", c_uint), ("data", c_void_p), ("size", c_size_t), ("back", c_size_t)]


def mlkem_key(seed):
    ctx, key, held = c_void_p(ssl.EVP_PKEY_CTX_new_from_name(None, b"ML-KEM-768", None)), c_void_p(), create_string_buffer(seed, 64)
    must(ssl.EVP_PKEY_fromdata_init(ctx))
    params = (Param * 2)(Param(b"seed", 5, ctypes.cast(held, c_void_p), 64, 0), Param(None, 0, None, 0, 0))
    must(ssl.EVP_PKEY_fromdata(ctx, byref(key), 0x87, params))
    return key


def mlkem_encapsulate(public):
    key = ssl.EVP_PKEY_new_raw_public_key_ex(None, b"ML-KEM-768", None, public, c_size_t(1184))
    if not key:
        return None
    ctx, a, b = c_void_p(ssl.EVP_PKEY_CTX_new(c_void_p(key), None)), c_size_t(1088), c_size_t(32)
    out, secret = create_string_buffer(1088), create_string_buffer(32)
    must(ssl.EVP_PKEY_encapsulate_init(ctx, None))
    must(ssl.EVP_PKEY_encapsulate(ctx, out, byref(a), secret, byref(b)))
    return out.raw, secret.raw


def mlkem_open(key, ciphertext):
    ctx, size, secret = c_void_p(ssl.EVP_PKEY_CTX_new(key, None)), c_size_t(32), create_string_buffer(32)
    must(ssl.EVP_PKEY_decapsulate_init(ctx, None))
    must(ssl.EVP_PKEY_decapsulate(ctx, secret, byref(size), ciphertext, c_size_t(1088)))
    return secret.raw


# ---- The questions, each with its right answer

questions = []


def ask(right, name, *fields):
    fields = [bytes([f]) if isinstance(f, int) else f for f in fields]
    questions.append((" ".join([name] + [f.hex() or "-" for f in fields]), right))


def damaged(data):
    at, out = rng.randrange(len(data)), bytearray(data)
    out[at] ^= 1 << rng.randrange(8)
    return bytes(out)


def private_key(order, size):
    kind = rng.randrange(8)
    if kind == 0:
        return rng.choice((1, 2, 3, order - 1, order - 2, order // 2, order // 2 + 1)).to_bytes(size, "big")
    return (int.from_bytes(some(size), "big") % (order - 1) + 1).to_bytes(size, "big")


P384_ORDER = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)
rsa_keys = []
for bits in (2048, 2048, 2049, 2050, 2056, 2057, 3072, 3000, 4096, 4095):
    key = c_void_p(must(ssl.EVP_PKEY_Q_keygen(None, None, b"RSA", c_size_t(bits))))
    rsa_keys.append((key, number(key, b"n"), number(key, b"e")))


def one_round(count):
    for hash in range(3):
        name = NAMES[hash].lower()
        for _ in range(3):
            key, data, info = text(), text(), text()
            ask(hashlib.new(name, data).hexdigest(), "hash", hash, data)
            ask(hmac.new(key, data, name).hexdigest(), "hmac", hash, key, data)
            size = rng.randrange(200)
            inner, out, last, at = hmac.new(key, data, name).digest(), b"", b"", 1
            while len(out) < size:
                last = hmac.new(inner, last + info + bytes([at]), name).digest()
                out, at = out + last, at + 1
            ask(out[:size].hex(), "hkdf", hash, key, data, info, bytes(size))
    for kind, (name, size) in enumerate(((b"AES-128-GCM", 16), (b"AES-256-GCM", 32), (b"ChaCha20-Poly1305", 32))):
        for _ in range(8):
            key, nonce, extra, data = some(size), some(12), text(), text()
            sealed = cipher(name, key, nonce, extra, data)
            body, tag = sealed[:-16], sealed[-16:]
            ask(sealed.hex(), "seal", kind, key, nonce, extra, data)
            ask("ok" + data.hex(), "open", kind, key, nonce, extra, body, tag)
            ask("none", "open", kind, key, nonce, extra, body, damaged(tag))
            if body:
                ask("none", "open", kind, key, nonce, extra, damaged(body), tag)
            if extra:
                ask("none", "open", kind, key, nonce, damaged(extra), body, tag)
    for _ in range(4):
        private, public = some(32), some(32)
        own, shared = x25519(private, public)
        ask(own.hex() + (shared.hex() if shared else "none"), "x25519", private, public)
    one, other = ec_key(0, private_key(P256_ORDER, 32)), ec_key(0, private_key(P256_ORDER, 32))
    private, peer = number(one, b"priv").rjust(32, b"\0"), octets(other, b"encoded-pub-key")
    own = octets(one, b"encoded-pub-key")
    ask(own.hex() + derive(one, other).hex(), "p256", private, peer)
    ask(own.hex() + "none", "p256", private, damaged(peer))
    # Signatures that the library makes are checked below, in a second pass.
    signed.append((one, private, text()))
    for curve, order, size in ((0, P256_ORDER, 32), (1, P384_ORDER, 48)):
        key, hash, message = ec_key(curve, private_key(order, size)), rng.randrange(3), text()
        public, signature = octets(key, b"encoded-pub-key"), sign(key, hash, message)
        ask("true", "ecdsa", curve, hash, public, message, signature)
        for bad in (damaged(signature), signature + b"\0", signature[:-1]):
            ask(str(verify(key, hash, message, bad)).lower(), "ecdsa", curve, hash, public, message, bad)
        ask("false", "ecdsa", curve, hash, public, message + b"x", signature)
        ask("false", "ecdsa", curve, hash, damaged(public), message, signature)
    for pss in (False, True):
        (key, n, e), hash, message = rng.choice(rsa_keys), rng.randrange(3), text()
        signature = sign(key, hash, message, pss)
        ask("true", "rsa", pss, hash, n, e, message, signature)
        ask("false", "rsa", not pss, hash, n, e, message, signature)
        ask("false", "rsa", pss, (hash + 1) % 3, n, e, message, signature)
        ask("false", "rsa", pss, hash, n, e, message, damaged(signature))
        ask("false", "rsa", pss, hash, n, e, message + b"x", signature)
        # The same signature, written as a number above the modulus.
        above = int.from_bytes(signature, "big") + int.from_bytes(n, "big")
        if above < 256 ** len(n):
            ask("false", "rsa", pss, hash, n, e, message, above.to_bytes(len(n), "big"))
    for _ in range(3):
        key_seed = some(64)
        key = mlkem_key(key_seed)
        public = octets(key, b"pub")
        ask(public.hex(), "mlkem_public", key_seed)
        ciphertext, secret = mlkem_encapsulate(public)
        ask(secret.hex(), "mlkem_open", key_seed, ciphertext)
        for bad in (damaged(ciphertext), some(1088)):
            ask(mlkem_open(key, bad).hex(), "mlkem_open", key_seed, bad)
        opened.append((key, public, some(32)))
        # A number that is too large, in one of the 768 places.
        at, wrong = rng.randrange(384) * 3, bytearray(public)
        wrong[at:at + 3] = rng.choice((b"\x01\x0d\x00", b"\x00\x10\xd0", b"\xff\xff\xff"))
        fits = mlkem_encapsulate(bytes(wrong)) is not None
        if fits:
            raise SystemExit("OpenSSL took a number that is too large")
        ask("none", "mlkem_encapsulate", bytes(wrong), some(32))


def run(lines):
    """The program's answers, from as many copies of it as there are processors."""
    parts = os.cpu_count() or 1
    def part(at):
        return subprocess.run([program], input="\n".join(lines[at::parts]) + "\n", capture_output=True, text=True, check=True).stdout.split("\n")
    lines = list(lines)
    with ThreadPoolExecutor(parts) as pool:
        found = list(pool.map(part, [at for at in range(parts) if lines[at::parts]]))
    return [found[at % parts][at // parts] for at in range(len(lines))]


signed, opened = [], []
for count in range(rounds):
    one_round(count)
wrong = 0
kinds = {}
for (line, right), found in zip(questions, run([line for line, _ in questions])):
    kinds[line.split(" ")[0]] = kinds.get(line.split(" ")[0], 0) + 1
    if found != right:
        wrong += 1
        print("DIFFERENT", line[:3000], "right:", right[:200], "found:", found[:200])

# What the library made, given to OpenSSL.
lines = ["sign %s %s" % (private.hex(), message.hex() or "-") for _, private, message in signed]
for (key, _, message), found in zip(signed, run(lines)):
    kinds["sign"] = kinds.get("sign", 0) + 1
    if not verify(key, 0, message, bytes.fromhex(found)):
        wrong += 1
        print("DIFFERENT sign", found)
lines = ["mlkem_encapsulate %s %s" % (public.hex(), random_bytes.hex()) for _, public, random_bytes in opened]
for (key, _, _), found in zip(opened, run(lines)):
    found = bytes.fromhex(found)
    kinds["mlkem_encapsulate"] = kinds.get("mlkem_encapsulate", 0) + 1
    if mlkem_open(key, found[:1088]) != found[1088:]:
        wrong += 1
        print("DIFFERENT mlkem_encapsulate")
print("seed", seed, " ".join("%s:%d" % pair for pair in sorted(kinds.items())))
print("%d questions, %d different" % (sum(kinds.values()), wrong))
sys.exit(1 if wrong else 0)
