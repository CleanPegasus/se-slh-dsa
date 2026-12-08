"""Gate 1: with ordinary in-memory seeds, the Swift core must produce the same
public key and the same signature, byte for byte, as RustCrypto slh-dsa 0.2.0."""
import os, subprocess, sys, time
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWIFT = os.path.join(root, ".build/release/slh-selftest")
RUST = os.path.join(root, "crosscheck/target/release/crosscheck")
N = {"128": 16, "192": 24, "256": 32}
def run(cmd):
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"FAILED: {cmd[0]} {cmd[1:3]}: {out.stderr.strip()}")
    return dict(l.split(" ", 1) for l in out.stdout.strip().splitlines())
ok = True
for level in ("128", "192", "256"):
    for kind in ("s", "f"):
        name = f"SLH-DSA-SHA2-{level}{kind}"
        n = N[level]
        for msg in (b"", b"Hello, world!", os.urandom(1000)):
            seeds = [os.urandom(n).hex() for _ in range(3)]
            args = [name, *seeds, msg.hex()]
            t = time.time(); s = run([SWIFT, "refsig", *args]); ts = time.time() - t
            r = run([RUST, "refsig", *args])
            same = s["pk"] == r["pk"] and s["sig"] == r["sig"]
            ok &= same
            print(f"{name}  msg {len(msg):4d} B  sig {len(s['sig'])//2:5d} B  pk {'same' if s['pk']==r['pk'] else 'DIFF'}  sig {'same' if s['sig']==r['sig'] else 'DIFF'}  (swift {ts:.1f}s)")
print("GATE 1:", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
