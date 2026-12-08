# EnclaveSLHDSA

A Swift library for SLH-DSA (FIPS 205) signatures whose root secret is
generated inside the Apple Secure Enclave and never leaves it. macOS 26+ and
iOS 26+. Prototype. Not audited.

```swift
import EnclaveSLHDSA

// Off the main thread: asks once for Touch ID / Face ID / the device password.
let approval = try EnclaveSLHDSA.approvedContext(reason: "create a signing key")
let (key, report) = try EnclaveSLHDSA.generateKey(.sha2_128s, authenticationContext: approval)
// `key` is Codable and contains nothing secret. Store it anywhere.

let signer = try EnclaveSLHDSA.Signer(key: key, authenticationContext: approval)
let signature = try signer.sign(message)            // a plain FIPS 205 signature

EnclaveSLHDSA.verify(signature: signature, message: message,
                     publicKey: key.publicKey, parameterSet: .sha2_128s)
```

The package also builds `se-slh-dsa`, a command-line signer on top of the
library, and `ios/EnclaveTest.xcodeproj`, a test app that uses it as a package.

## How it works

SLH-DSA signing needs one thing from its secret key: a keyed hash that
produces the one-time secret values. Everything else is public hashing. The
enclave does not offer a keyed hash, but it offers ML-KEM, and ML-KEM has one
inside. FIPS 203 decapsulation of an input that is not a real ciphertext
returns `SHAKE256(z || input)`, where `z` is a 32-byte secret in the private
key ("implicit rejection"). With the key generated in the enclave:

    enclave.decapsulate(input) = SHAKE256(z || input)[0..32]

- **Root secret**: `z`, inside an enclave ML-KEM-768 key.
- **Derivation**: one enclave call per XMSS tree, one per FORS key pair, one
  for the randomizer R. The input is a fixed 1088-byte encoding of purpose,
  parameter set, PK.seed and tree address (`Sources/SLHCore/Oracle.swift`).
  The n-byte result is used where FIPS 205 uses SK.seed for that tree.
- **Assumption**: SHAKE256 with a secret 256-bit prefix is a PRF. It does not
  depend on the lattice problem behind ML-KEM.
- **To a verifier**: ordinary FIPS 205 signatures and public keys. The SHAKE
  never appears in a signature; a verifier of the SHA2 sets runs only SHA-256
  (and SHA-512 at the 192/256 levels).

## How the secrets are handled

**The top-tree seed** is as powerful as the whole key. It is needed once, at
key generation, and never again:

- Key generation finishes every second-layer tree first and wipes their seeds.
  The top-tree seed is the last thing requested from the enclave.
- It is wiped as soon as the top tree's leaves and signatures are computed, and
  that step runs on all cores to keep it short. Measured on an M5 Pro: 0.10 to
  0.18 ms for the "f" sets, 0.92 to 1.36 ms for the "s" sets.
- The top tree's public data is stored with the key. Signing has no code path
  that asks for the top-tree seed, and the secret source refuses if asked.

**All secret bytes** the library handles live in one block of protected memory
(`Sources/SLHCore/SecureMemory.swift`):

- a private mapping with an inaccessible guard page on each side;
- locked into RAM (`mlock`), so never written to swap;
- not inherited by child processes;
- accessible only while a key generation or signature is running, and zeroed
  and made inaccessible again when it ends, including when it fails part-way;
- the enclave's answer is copied straight into it, and the seed, the one-time
  secret value being hashed, and the SHA-256 working state all stay inside it.
  Only values that are public (chain ends, tree nodes, signature elements) are
  copied out.

**Second-layer seeds** were the most powerful values handled while signing:
one of them forges after about 8 to 16 tries ("f" sets) or 256 to 512 tries
("s" sets), by choosing a message that lands in its tree.

- Key generation stores the public leaves of every second-layer tree with the
  key (this makes the stored key 4 to 9 MB for "s" sets).
- Signing therefore needs a second-layer seed only to derive the one WOTS+ key
  pair that signs. It derives that key pair's start values, wipes the seed, and
  only then does the rest of the work.
- Measured on an M5 Pro, the second-layer seed is present for 2 to 4
  microseconds, against 0.07 to 1.4 ms before this change. The count starts
  when the library receives the enclave's answer; time inside Apple's code
  before that is not included.
- The key pair derived from it stays a little longer (not measured separately;
  about 300 more hash calls). It forges after about 64 to 256 tries ("f") or
  65,000 to 262,000 tries ("s").
- **This moves the exposure down one layer; it does not remove it.** The
  third-layer seed is still present while its whole tree is computed, on every
  signature, and it forges after the same 64 to 256 tries ("f") or 65,000 to
  262,000 tries ("s"). That is still trivial work. Someone who can read this
  memory during a signature can still forge.
- The enclave still hands a second-layer seed to any program that holds the
  stored key and an approval.
- If the stored second-layer data is altered, signing is refused (tested).
- Keys made before this change have no stored second-layer data and still
  work the old way.

Seeds for the lower layers are still present while their trees are computed,
one at a time. Measured on an M5 Pro, per signature:

| Parameter set | Enclave calls | Sign  | Second-layer seed | All seeds, total |
|---------------|---------------|-------|-------------------|------------------|
| SHA2-128f     | 23            | 61 ms | 2.2 µs            | 1.8 ms           |
| SHA2-128s     | 8             | 44 ms | 2.7 µs            | 7.6 ms           |
| SHA2-192f     | 23            | 61 ms | 2.7 µs            | 2.4 ms           |
| SHA2-192s     | 8             | 65 ms | 3.4 µs            | 20.7 ms          |
| SHA2-256f     | 18            | 48 ms | 3.2 µs            | 3.7 ms           |
| SHA2-256s     | 9             | 56 ms | 4.0 µs            | 23.1 ms          |

Sign times are for the command-line tool, which reloads the stored key on
every run. Key generation takes 21 to 37 ms for "f" sets and 0.7 to 1.6 s for
"s" sets. At most one second-layer seed per CPU core is present at a time
during key generation.

## What is and is not protected

Protected:

- The root secret exists only in the enclave.
- Nothing secret is stored. The stored key is an enclave key handle that only
  this device's enclave can use, the public key, and public top-tree data.
- The library's own copies of derived seeds are in locked, guarded memory for
  the times above. After a key generation and a signature, a search of the
  whole process's writable memory found neither the top-tree seed nor any
  second-layer seed (tested with a software stand-in for the enclave key; see
  "What was checked").

Not protected, or not established:

- **Any program that holds the stored key can ask the enclave directly.** The
  enclave does not know which inputs are "allowed". A program with the key
  handle can ask for a derived seed, including the top-tree seed, and one such
  seed is enough to forge. Locked memory does nothing about this. The defence
  is the user-presence requirement, which is the library default
  (`requireUserPresence: true`): the enclave then refuses every use without
  Touch ID, Face ID or the device password. An approval is not tied to
  particular messages, so a program that obtains one can make any enclave
  call while it lasts.
- **A process allowed to debug this one can read its memory.** Locked pages
  stop swap and stray reads; they do not stop a debugger. Tested on macOS with
  a known value held in the protected block:

  | Build of the host program            | Ordinary program | Debugger (`lldb`)    |
  |--------------------------------------|------------------|----------------------|
  | Plain (ad-hoc signed)                | refused          | **read the value**   |
  | Hardened runtime                     | refused          | refused              |
  | Plain + `denyDebuggerAttach()`       | refused          | refused              |

  So whether another program can read the keys is decided by how the host app
  is signed and started, not by the memory locking. The library gives the host
  three calls: `ProcessHardening.assess()` reports whether this process is
  signed so that debuggers are shut out; `requireProtected()` throws if it is
  not; `denyDebuggerAttach()` (macOS) shuts them out for the life of the
  process. The command-line tool calls all three and refuses to run otherwise.
  The debugger read on the plain build succeeded from this session's shell; I
  could not tell whether macOS asked for approval first, which decides how
  easy that read is for malware. Not tested: a debugger run as root, a Mac
  with System Integrity Protection off, and anything on iOS. On iOS the
  library cannot inspect its own signature, so `requireProtected()` only
  detects an attached debugger there; the expectation is that development
  builds are debuggable and App Store builds are not.
- **Memory the library does not own.** The enclave's answer first arrives in a
  CryptoKit `SymmetricKey`, and CommonCrypto's SHA-256 uses its own stack and
  registers. The library cannot lock or wipe those.
- **Derived seeds still pass through memory.** This shortens and confines the
  exposure. It does not remove it; only running all of SLH-DSA inside the
  enclave would, and Apple does not offer that.
- **No backup or export.** If the device or its enclave is lost or erased,
  the key is gone.
- **Only the FIPS 205 parameter sets.** A smaller-signature variant (`w` = 256,
  24-37% fewer bytes) was built and then removed, because a standard verifier
  rejects it.
- **Not FIPS 205 key generation.** There is no SK.seed, so known-answer tests
  cannot be reproduced. Verifiers cannot tell the difference.

## What was checked

On the Mac, with the current code:

- **Unchanged output** (`tests/reference/`): signatures saved from the earlier
  implementation are reproduced byte for byte, for all six sets, with and
  without a context string. The keys that made them are tied to one Mac's
  enclave and are not in this repository, so this check runs only there.
- **Core vs RustCrypto** (`tests/gate1_core_matches_rustcrypto.py`): with
  ordinary seeds, public keys and signatures are byte-identical to `slh-dsa`
  0.2.0 for all six SHA2 sets, and identical whether one or many threads work.
- **Oracle path** (`tests/gate2_oracle_is_shake256.py`): with a software
  ML-KEM-768 key whose `z` is known, every encoder input decapsulates to
  `SHAKE256(z || input)`; signatures verify in `slh-dsa` and `fips205`; the
  top-tree seed is requested last at key generation and never when signing;
  and the protected memory reads back as all zero after key generation, after
  signing, and after a signature that fails part-way.
- **Second layer**: signatures are the same bytes with and without the stored
  second-layer data, and the stored key pair is compared with the derived one
  on every signature.
- **Debugger**: the table above. The library's own assessment agreed with it:
  it reported the plain build as unprotected and the hardened one as protected.
- **Real enclave** (`tests/gate3_enclave_end_to_end.sh`): fresh keys for all
  six sets, signing in separate processes, every signature accepted by
  `slh-dsa` 0.2.0 and `fips205` 0.5.0; changed message, flipped bit and wrong
  context rejected. A hardened-runtime build of the signer still reaches the
  enclave and gives identical output.
- **Nothing left behind** (`tests/gate4_no_seed_left_in_memory.py`): with the
  software key, the expected top-tree seed and every second-layer seed were
  computed in a separate process. After key generation and a signature, a
  search of about 340 MB of the test process's writable memory found none of
  them, for all six sets. A value planted in ordinary memory was found, so the
  search works. This is a stand-in: on a device the keyed hash runs in the
  enclave, not in the process.
- **Approval-gated keys on this code**: tested on the iPhone (below). On the
  Mac, a gated key was refused without an approval; creating one and signing a
  batch under one approval were tested on the earlier implementation only.

Not checked: that the enclave computes exactly `SHAKE256(z || input)` (`z`
cannot be read; inferred from its behaviour matching the software version),
and NIST ACVP vectors.

On a physical iPhone 17 (iOS 27.2.1), with the current code, release build.
The phone's output (keys, messages, signatures) is not kept in this repository.

- **Memory locking works there**: keys were created and the protected block
  read back as all zero after every signature.
- **11 signatures made on the phone** (128f, 128s, and a Face ID-gated 128s
  key) were accepted by `slh-dsa` 0.2.0 and `fips205` 0.5.0 on the Mac; a
  swapped message and a flipped bit were rejected.
- **Face ID**: one approval covered creating a gated 128s key (513 enclave
  calls over 3.1 s). Signing without an approval was refused. One approval
  then covered 5 signatures.

| On the iPhone 17 | Sign      | Key generation | Top-tree seed | Second-layer seed |
|------------------|-----------|----------------|---------------|-------------------|
| SHA2-128f        | 57-60 ms  | 21 ms          | 0.09 ms       | 2-8 µs            |
| SHA2-128s        | 40-42 ms  | 2.7 s          | 3.5 ms        | 2-15 µs           |
| SHA2-128s, gated | 43-65 ms  | 3.1 s          | 3.6 ms        | 2.5-4.4 µs        |

About 1.9 ms per enclave call. On the phone the library cannot tell whether
its own build is debuggable (as expected), and this was a development build,
which is. The other four parameter sets were not run on the phone.

## Command-line tool

    swift build -c release
    .build/release/se-slh-dsa keygen --params SLH-DSA-SHA2-128s --key my.json
    .build/release/se-slh-dsa sign   --key my.json --in msg.bin --out msg.sig
    .build/release/se-slh-dsa sign-batch --key my.json --out-dir sigs -- a.bin b.bin
    .build/release/se-slh-dsa verify --key my.json --in msg.bin --sig msg.sig
    .build/release/se-slh-dsa pubkey --key my.json
    .build/release/se-slh-dsa protection          # could a debugger read this process?

New keys need Touch ID or the login password for every use; one approval
covers everything a single command does. `keygen --no-touch-id` creates a key
without that requirement. `--hedged` adds fresh randomness to each
signature. `--context <hex>` sets the FIPS 205 context string. The tool
disables core dumps and denies debugger attachment at start. SHA2 parameter
sets only.
