"""Gate 2: with a software ML-KEM-768 key whose secret z is known,
(a) every real encoder input decapsulates to SHAKE256(z || input)[:32];
(b) the encoder layout matches its documentation, rebuilt here independently;
(c) a full keygen + sign through the oracle path verifies with slh-dsa and fips205,
    asks for the top-tree seed last (keygen) or never (signing), and leaves the
    protected memory all zero afterwards, including after a failed signature."""
import hashlib, os, subprocess, sys, tempfile
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWIFT = os.path.join(root, ".build/release/slh-selftest")
RUST = os.path.join(root, "crosscheck/target/release/crosscheck")
def run(cmd, check=True):
    out = subprocess.run(cmd, capture_output=True, text=True)
    if check and out.returncode != 0:
        sys.exit(f"FAILED: {cmd[:3]}: {out.stderr.strip()} {out.stdout.strip()}")
    return out
ok = True
seed = os.urandom(64); z = seed[32:]

# (a)
lines = run([SWIFT, "encoder", seed.hex()]).stdout.strip().splitlines()
inputs = []
for l in lines:
    _, c, _, out = l.split(" ")
    c = bytes.fromhex(c); inputs.append(c)
    ok &= len(c) == 1088 and hashlib.shake_256(z + c).hexdigest(32) == out
print(f"(a) {len(lines)} encoder inputs, all 1088 bytes and all equal to SHAKE256(z||c): {ok}")
print(f"    distinct inputs: {len(set(inputs)) == len(inputs)}; zero bytes in a typical input: {inputs[0].count(0)}/1088")
ok &= len(set(inputs)) == len(inputs)

# (b) The top-tree-seed input of every parameter set, rebuilt here from the
# documented layout. (id, n, d) per set, in the order the tool prints them;
# each set prints 5 inputs and the first is "XMSS tree seed, top layer, tree 0".
# Gate 4 builds its search targets the same way, so this also checks those.
LAYOUT = [(1, 16, 7), (2, 16, 22), (3, 24, 7), (4, 24, 22), (5, 32, 8), (6, 32, 17)]
b_ok = len(inputs) == 5 * len(LAYOUT)
for i, (pid, n, d) in enumerate(LAYOUT):
    want = bytearray(1088)
    tag = b"SE-SLH-DSA v1 ML-KEM-768 reject"
    want[0:len(tag)] = tag
    want[32], want[33], want[34] = 1, pid, n
    want[36:36 + n] = bytes(0xa0 + j for j in range(n))
    want[68:72] = (d - 1).to_bytes(4, "big")
    b_ok &= b_ok and bytes(want) == inputs[5 * i]
print(f"(b) documented layout reproduces the encoder output for all {len(LAYOUT)} sets: {b_ok}")
ok &= b_ok

# (c)
N = {"128": 16, "192": 24, "256": 32}
with tempfile.TemporaryDirectory() as d:
    for level in ("128", "192", "256"):
        for kind in ("s", "f"):
            name = f"SLH-DSA-SHA2-{level}{kind}"
            msg = os.urandom(200)
            o = dict(l.split(" ", 1) for l in run([SWIFT, "softkem", name, seed.hex(), os.urandom(N[level]).hex(), msg.hex()]).stdout.strip().splitlines())
            mp, sp = os.path.join(d, "m"), os.path.join(d, "s")
            open(mp, "wb").write(msg); open(sp, "wb").write(bytes.fromhex(o["sig"]))
            good = run([RUST, "verify", name, o["pk"], mp, sp], check=False)
            open(mp, "wb").write(msg + b"x")
            bad = run([RUST, "verify", name, o["pk"], mp, sp], check=False)
            flags = ["keygen_top_seed_last", "sign_never_asks_top", "wiped_after_keygen", "wiped_after_sign", "wiped_after_failure"]
            bad_flags = [f for f in flags if o.get(f) != "true"]
            c_ok = good.returncode == 0 and bad.returncode == 1 and not bad_flags
            ok &= c_ok
            print(f"(c) {name}: both verifiers accept: {good.returncode == 0}; changed message rejected: {bad.returncode == 1}; "
                  f"top seed asked last at keygen and never when signing: {'keygen_top_seed_last' not in bad_flags and 'sign_never_asks_top' not in bad_flags}; "
                  f"memory zero after keygen, sign and a failed sign: {not any(f.startswith('wiped') for f in bad_flags)}; "
                  f"calls {o['keygen_calls']}+{o['sign_calls']}; top seed {o['top_seed_ms']} ms")
print("GATE 2:", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
