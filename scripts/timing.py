#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check that what the library does is the same for every secret.

Usage: scripts/timing.py STEPS [VALGRIND...]

STEPS is the program that `bazel build //tests/timing:steps` or `:steps_o3`
makes. For each thing that works with a secret, this runs it with different
secrets, and valgrind writes down the address of every instruction, and every
place in memory that is read or written. All of it has to be the same. So
nothing that an attacker could measure through the program's path, or through
the processor's caches, depends on the secret.

It also looks for the instructions whose time depends on their numbers: a
division must not be in any function of the library that handles secrets.
"""
import hashlib, os, random, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

program, valgrind = sys.argv[1], sys.argv[2:] or ["valgrind"]
rng = random.Random(1)
SIZE = 1088


def secrets(count=6):
    """Random ones, and two that are far from random. Each thing uses as many of the
    bytes as it needs."""
    return [rng.randbytes(SIZE) for _ in range(count)] + [bytes([1]) * SIZE, bytes([0xFE]) * SIZE]


def ciphertexts():
    """One that was made for the key that the program uses, and others that were not:
    nobody may find out which is which."""
    real = subprocess.run([program, "mlkem_encapsulate", name_of(bytes(SIZE))], capture_output=True, check=True).stdout[:SIZE]
    return [real, real[:-1] + bytes([real[-1] ^ 1]), bytes([real[0] ^ 1]) + real[1:], bytes(SIZE), b"\xff" * SIZE] + secrets()


folder = tempfile.TemporaryDirectory()


def name_of(secret):
    path = os.path.join(folder.name, hashlib.sha256(secret).hexdigest())
    with open(path, "wb") as file:
        file.write(secret)
    return path


def shape(operation, out):
    """What is public about a result, and may change what is done. A signature in DER
    leaves out zeros in front of a number, and may add one."""
    if operation != "p256_sign":
        return len(out)
    second = 5 + out[3]
    return len(out), out[3], out[4] == 0, out[second], out[second + 1] == 0


def address(name):
    """Where a function of the program starts, as valgrind writes it."""
    table = subprocess.run(["nm", program], capture_output=True, text=True, check=True).stdout
    found = re.search(r"^([0-9a-f]+) T %s$" % name, table, re.M).group(1)
    return ("\nI  %08x," % int(found, 16)).encode()


begins, ends = address("work_begins"), address("work_ends")


def steps(operation, secret):
    """A hash of every step of the library's work, how many there were, and the result."""
    path = name_of(secret)
    command = valgrind + ["--tool=lackey", "--trace-mem=yes", "--log-fd=2", program, operation, path]
    with open(path + operation, "wb") as out:
        run = subprocess.Popen(command, stdout=out, stderr=subprocess.PIPE)
    seen, count, held, inside, done = hashlib.sha256(), 0, b"", False, False
    while piece := run.stderr.read(1 << 20):
        held += piece
        if not inside and (at := held.find(begins)) >= 0:
            held, inside = held[at + len(begins):], True
        if inside and not done and (at := held.find(ends)) >= 0:
            held, done = held[:at], True
            seen.update(held)
            count += held.count(b"\n")
        # The end of a piece may have half of what is looked for.
        elif inside and not done:
            seen.update(held[:-64])
            count += held[:-64].count(b"\n")
        held = held[-64:]
    if run.wait() != 0 or not done:
        raise SystemExit("%s failed" % operation)
    with open(path + operation, "rb") as out:
        return seen.hexdigest(), count, out.read()


work = {
    "x25519": secrets(),
    "p256_agree": secrets(),
    # These come in groups, by their shape.
    "p256_sign": secrets(14),
    "secp256k1_sign": secrets(),
    "mlkem_encapsulate": secrets(),
    "mlkem_open": ciphertexts(),
    "aes_128_gcm": secrets(),
    "aes_256_gcm": secrets(),
    "chacha20_poly1305": secrets(),
    "hkdf": secrets(),
    "ct_eq": [b"\x55" * at + b"\x54" + b"\x55" * (SIZE - 1 - at) for at in (0, 1, 500, SIZE - 1)] + secrets(),
}
failed = False
with ThreadPoolExecutor(os.cpu_count()) as pool:
    for operation, secret in work.items():
        by_shape = {}
        for seen, count, out in pool.map(lambda s: steps(operation, s), secret):
            by_shape.setdefault(shape(operation, out), []).append((seen, count))
            # If this looked at nothing, it would always pass.
            if count < 10_000:
                raise SystemExit("valgrind wrote down only %d steps" % count)
        same = all(len(set(group)) == 1 for group in by_shape.values())
        compared = sum(len(group) for group in by_shape.values() if len(group) > 1)
        if compared < 4:
            raise SystemExit("too few secrets to compare for " + operation)
        failed |= not same
        print("%-18s %s: %d secrets, %d steps each" % (operation, "the same" if same else "DIFFERENT", compared, count))

# These divide to count the blocks that some data has, which is no secret.
COUNTING = ("mlkem::impl-Poly::layer", "mlkem::impl-Poly::layer_back", "hkdf::hkdf_expand")
function, divides = "", set()
for line in subprocess.run(["objdump", "-d", "--no-show-raw-insn", program], capture_output=True, text=True, check=True).stdout.splitlines():
    start = re.match(r"^[0-9a-f]+ <(.*?)(#\w+)?>:$", line)
    if start:
        function = start.group(1)
    elif re.search(r"\tv?(div|idiv|fdiv|sqrt)", line) and function.startswith("crypto::"):
        divides.add(function)
others = [name for name in sorted(divides) if name.removeprefix("crypto::") not in COUNTING]
print("functions that divide to count:", len(divides) - len(others), "and others:", ", ".join(others) or "none")
sys.exit(1 if failed or others else 0)
