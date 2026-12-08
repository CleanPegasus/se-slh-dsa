"""Gate 4: after key generation and one signature, are any of the powerful
seeds still somewhere in the process's ordinary memory?

Uses the software ML-KEM key (known z), so the expected seeds can be computed
here, in a different process: the top-tree seed and every second-layer tree
seed (the signature's path uses exactly one of those). They are handed to the
test process XORed with 0xFF, and it searches all of its writable memory.

This is a stand-in for the enclave path: the library code is identical, but
here the keyed hash is computed inside the process by CryptoKit's software
ML-KEM, where on a device it is computed inside the enclave."""
import hashlib, os, subprocess, sys
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWIFT = os.path.join(root, ".build/release/slh-selftest")
SETS = {"SLH-DSA-SHA2-128s": (1, 16, 7, 9), "SLH-DSA-SHA2-128f": (2, 16, 22, 3), "SLH-DSA-SHA2-192s": (3, 24, 7, 9),
        "SLH-DSA-SHA2-192f": (4, 24, 22, 3), "SLH-DSA-SHA2-256s": (5, 32, 8, 8), "SLH-DSA-SHA2-256f": (6, 32, 17, 4)}
def enclave_input(pid, n, pk_seed, layer, tree):
    c = bytearray(1088)
    tag = b"SE-SLH-DSA v1 ML-KEM-768 reject"
    c[0:len(tag)] = tag
    c[32], c[33], c[34] = 1, pid, n
    c[36:36 + n] = pk_seed
    c[68:72] = layer.to_bytes(4, "big"); c[72:80] = tree.to_bytes(8, "big")
    return bytes(c)
ok = True
for name, (pid, n, d, hp) in SETS.items():
    seed = os.urandom(64); z = seed[32:]; pk_seed = os.urandom(n); msg = os.urandom(100)
    seeds = [hashlib.shake_256(z + enclave_input(pid, n, pk_seed, d - 1, 0)).digest(32)[:n]]
    seeds += [hashlib.shake_256(z + enclave_input(pid, n, pk_seed, d - 2, t)).digest(32)[:n] for t in range(1 << hp)]
    masked = [bytes(b ^ 0xFF for b in s).hex() for s in seeds]
    out = subprocess.run([SWIFT, "scan", name, seed.hex(), pk_seed.hex(), msg.hex(), *masked], capture_output=True, text=True)
    if out.returncode != 0: sys.exit(f"FAILED {name}: {out.stderr.strip()}")
    lines = out.stdout.strip().splitlines()
    info = dict(l.split(" ", 1) for l in lines if not l.startswith("needle"))
    hits = {int(l.split()[1]): int(l.split()[3]) for l in lines if l.startswith("needle")}
    top = hits[0]; second = sum(v for k, v in hits.items() if k > 0)
    good = info["control_found"] == "true" and top == 0 and second == 0
    ok &= good
    mb = int(info["regions"].split()[2]) / 1e6
    print(f"{name}: searched {mb:.0f} MB of writable memory; planted control found: {info['control_found']}; "
          f"top-tree seed found {top} time(s); any of {len(seeds)-1} second-layer seeds found {second} time(s)")
print("GATE 4:", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
