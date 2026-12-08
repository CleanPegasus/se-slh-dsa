# How does the EnclaveSLHDSA library sign with a secret that stays in the Secure Enclave?

_Repo: `se-slh-dsa` · At: `working copy` · Drawn: 2026-12-08_

EnclaveSLHDSA is a Swift library that makes SLH-DSA (FIPS 205) signatures. The Secure Enclave makes the root secret and never releases it.

SLH-DSA needs one secret operation: a keyed hash. The Secure Enclave has no keyed hash, but its ML-KEM-768 key contains one. When the library sends an input that is not a real ciphertext, the enclave returns SHAKE256(z || input). The value z is the root secret.

The library uses each answer as a derived seed for one tree of the signature. It hashes the seed in protected memory, copies out only public values, and wipes the seed.

The result is a normal FIPS 205 signature. Any FIPS 205 verifier accepts it.

## Views

1. [Where secrets live](#1-the-root-secret-stays-in-the-secure-enclave-and-derived-seeds-stay-in-protected-memory)
2. [Key generation](#2-how-generatekey-builds-the-public-key-and-asks-for-the-top-tree-seed-last)
3. [One signature](#3-how-signersign-makes-one-signature-from-the-bottom-of-the-tree-to-the-top)

## 1. The root secret stays in the Secure Enclave and derived seeds stay in protected memory

_Trust boundaries_

Each red dashed zone is a trust boundary. Red arrows carry secret bytes. Follow the numbers for one signature.

```mermaid
flowchart LR
  subgraph n_enclave["Secure Enclave (boundary)"]
    n_kem[/"<b>ML-KEM-768 key</b><br/><i>secret · holds z</i><br/>Returns SHAKE256(z || input) for each enclave input."/]
  end
  subgraph n_process["Host app process (boundary)"]
    subgraph n_lib["EnclaveSLHDSA package (package)"]
      n_api["<b>EnclaveSLHDSA</b><br/><i>library · public API</i><br/>Offers generateKey, Signer.sign and verify."]
      n_core["<b>SLHCore</b><br/><i>component · FIPS 205, SHA2 sets</i><br/>Builds the trees, makes the signature, and verifies signatures."]
      n_arena[/"<b>SecureArena</b><br/><i>secret · mlock + guard pages</i><br/>Holds each derived seed while SLHCore hashes it."/]
    end
    n_host["<b>Host app</b><br/><i>service · Swift</i><br/>Calls the library and decides what to sign."]
  end
  n_user(["<b>User</b><br/><i>person</i><br/>Approves each use with Face ID, Touch ID or the device password."])
  n_stored[/"<b>StoredKey</b><br/><i>file · JSON</i><br/>Stores the enclave key handle and public tree data."/]
  n_verifier("<b>FIPS 205 verifier</b><br/><i>external</i><br/>Checks a signature with the public key only.")
  n_host -->|"1. asks for a signature"| n_api
  n_api -->|"2. reads public tree data"| n_stored
  n_user -->|"3. approves the use (LAContext)"| n_kem
  n_core -->|"4. sends enclave input (decapsulate)"| n_kem
  n_kem -->|"5. returns derived seed"| n_arena
  n_core -->|"6. hashes seed, then wipes"| n_arena
  n_api -->|"7. returns signature"| n_host
  n_host -->|"8. sends signature"| n_verifier
  style n_enclave stroke:#e03131,stroke-dasharray:6 4,fill:none
  style n_process stroke:#e03131,stroke-dasharray:6 4,fill:none
```

1. The Host app asks EnclaveSLHDSA to sign a message.
2. EnclaveSLHDSA reads the StoredKey: the enclave key handle and the public tree data.
3. The User approves the use. The Secure Enclave refuses the ML-KEM-768 key without this approval.
4. SLHCore sends one enclave input for each seed it needs. The input names one tree, not the message.
5. The ML-KEM-768 key returns SHAKE256(z || input). The library copies this derived seed straight into the SecureArena.
6. SLHCore hashes the derived seed inside the SecureArena. It copies out only public values and then wipes the seed.
7. EnclaveSLHDSA verifies the finished signature and returns it to the Host app.
8. The Host app sends the signature to a FIPS 205 verifier. The verifier needs only the public key.

| Box | What it does | Code |
|---|---|---|
| **User** (person) | Approves each use with Face ID, Touch ID or the device password. | — |
| **Host app** (service) | Calls the library and decides what to sign. | `Sources/se-slh-dsa/main.swift`, `ios/App/EnclaveTests.swift` |
| **EnclaveSLHDSA** (library) | Offers generateKey, Signer.sign and verify. | `Sources/EnclaveSLHDSA/EnclaveSLHDSA.swift` |
| **SLHCore** (component) | Builds the trees, makes the signature, and verifies signatures. | `Sources/SLHCore/SecureSigner.swift`, `Sources/SLHCore/Core.swift`, `Sources/SLHCore/Oracle.swift` |
| **SecureArena** (secret) | Holds each derived seed while SLHCore hashes it. | `Sources/SLHCore/SecureMemory.swift` |
| **ML-KEM-768 key** (secret) | Returns SHAKE256(z || input) for each enclave input. | `Sources/EnclaveSLHDSA/EnclaveSLHDSA.swift` |
| **StoredKey** (file) | Stores the enclave key handle and public tree data. | `Sources/EnclaveSLHDSA/EnclaveSLHDSA.swift` |
| **FIPS 205 verifier** (external) | Checks a signature with the public key only. | — |

## 2. How generateKey builds the public key and asks for the top-tree seed last

_Runtime flow_

Read from top to bottom. Each arrow is one call. The Secure Enclave answers one enclave input at a time.

```mermaid
sequenceDiagram
  participant n_host as Host app
  participant n_api as EnclaveSLHDSA
  participant n_core as SLHCore
  participant n_arena as SecureArena
  participant n_kem as Secure Enclave
  n_host->>n_api: 1. generateKey
  n_api->>n_kem: 2. create ML-KEM-768 key
  n_api->>n_core: 3. slhKeygen
  n_core->>n_kem: 4. ask for second-layer seed
  n_kem-->>n_arena: 5. derived seed
  n_core->>n_arena: 6. build tree, keep leaves, wipe
  n_core->>n_kem: 7. ask for top-tree seed
  n_kem-->>n_arena: 8. top-tree seed
  n_core->>n_arena: 9. build top tree, sign roots, wipe
  n_core-->>n_api: 10. PK.root and tree data
  n_api-->>n_host: 11. StoredKey
```

1. The Host app calls generateKey with a parameter set, for example SLH-DSA-SHA2-128s.
2. EnclaveSLHDSA asks the Secure Enclave to create an ML-KEM-768 key. The enclave makes the root secret z inside itself.
3. EnclaveSLHDSA makes a random public PK.seed and calls slhKeygen in SLHCore.
4. SLHCore asks the Secure Enclave for the seed of one second-layer tree. It repeats steps 4 to 6 for each second-layer tree.
5. The Secure Enclave writes the derived seed into the SecureArena.
6. SLHCore builds that tree, keeps its public leaves and its root, and wipes the seed.
7. Then SLHCore asks for the top-tree seed. This is the last request of key generation.
8. The Secure Enclave writes the top-tree seed into the SecureArena.
9. SLHCore builds the top tree and signs each second-layer root with it. Then it wipes the top-tree seed.
10. SLHCore returns PK.root, the top-tree leaves, the top-tree signatures and the second-layer leaves. All of these are public.
11. EnclaveSLHDSA returns the StoredKey. Signing never needs the top-tree seed again.

| Box | What it does | Code |
|---|---|---|
| **Host app** (service) | Starts key generation. | `Sources/se-slh-dsa/main.swift` |
| **EnclaveSLHDSA** (library) | Creates the enclave key and returns the StoredKey. | `Sources/EnclaveSLHDSA/EnclaveSLHDSA.swift` |
| **SLHCore** (component) | Runs slhKeygen. | `Sources/SLHCore/SecureSigner.swift` |
| **SecureArena** (secret) | Holds seeds while SLHCore hashes them. | `Sources/SLHCore/SecureMemory.swift` |
| **Secure Enclave** (secret) | Keeps z and answers enclave inputs. | `Sources/EnclaveSLHDSA/EnclaveSLHDSA.swift` |

## 3. How Signer.sign makes one signature from the bottom of the tree to the top

_Runtime flow_

Read from top to bottom. One derived seed is in the SecureArena at a time. The top layer needs no seed.

```mermaid
sequenceDiagram
  participant n_host as Host app
  participant n_api as EnclaveSLHDSA
  participant n_core as SLHCore
  participant n_arena as SecureArena
  participant n_kem as Secure Enclave
  participant n_stored as StoredKey
  n_host->>n_api: 1. sign(message)
  n_api->>n_core: 2. slhSign
  n_core->>n_kem: 3. ask for randomizer R
  n_core->>n_core: 4. hash message, pick path
  n_core->>n_kem: 5. ask for FORS seed
  n_core->>n_arena: 6. sign digest with FORS, wipe
  n_core->>n_kem: 7. ask for lower tree seed
  n_core->>n_arena: 8. build tree, sign, wipe
  n_core->>n_kem: 9. ask for second-layer seed
  n_core->>n_arena: 10. derive one key pair, wipe seed
  n_core->>n_stored: 11. read top-tree signature
  n_core-->>n_api: 12. signature
  n_api->>n_api: 13. verify signature
  n_api-->>n_host: 14. signature
```

1. The Host app calls sign with a message.
2. EnclaveSLHDSA calls slhSign in SLHCore with the public tree data from the StoredKey.
3. SLHCore asks the Secure Enclave for the randomizer R. R is public: it is the first part of the signature.
4. SLHCore hashes R, the public key and the message. The digest picks one FORS key pair and one path of trees.
5. SLHCore asks the Secure Enclave for the seed of that FORS key pair. The enclave writes it into the SecureArena.
6. SLHCore signs the digest with FORS inside the SecureArena and wipes the seed.
7. SLHCore asks for the seed of the lowest tree on the path. It repeats steps 7 and 8 for each layer below the second layer.
8. SLHCore builds the tree on all CPU cores, signs the root from the layer below with one WOTS+ key pair, and wipes the seed.
9. Then SLHCore asks for the seed of the second-layer tree on the path.
10. SLHCore derives one WOTS+ key pair from it and wipes the seed at once. The StoredKey gives the leaves of this tree.
11. SLHCore reads the top-tree signature and leaves from the StoredKey. The top layer needs no seed.
12. SLHCore returns the signature: R, the FORS part, and one tree part for each layer.
13. EnclaveSLHDSA verifies the signature with slhVerify. It discards a signature that does not verify.
14. EnclaveSLHDSA returns the signature to the Host app.

| Box | What it does | Code |
|---|---|---|
| **Host app** (service) | Gives the message to sign. | `Sources/se-slh-dsa/main.swift` |
| **EnclaveSLHDSA** (library) | Runs Signer.sign and checks the result. | `Sources/EnclaveSLHDSA/EnclaveSLHDSA.swift` |
| **SLHCore** (component) | Runs slhSign. | `Sources/SLHCore/SecureSigner.swift` |
| **SecureArena** (secret) | Holds one seed at a time. | `Sources/SLHCore/SecureMemory.swift` |
| **Secure Enclave** (secret) | Keeps z and answers enclave inputs. | `Sources/EnclaveSLHDSA/EnclaveSLHDSA.swift` |
| **StoredKey** (file) | Gives the public tree data. | `Sources/EnclaveSLHDSA/EnclaveSLHDSA.swift` |

## Words used here

- **Root secret (z)**: A 32-byte value inside the enclave ML-KEM-768 key. It never leaves the Secure Enclave. All other secrets come from it.
- **Enclave input**: A fixed 1088-byte block that names one seed: its purpose, the parameter set, PK.seed and the tree address. EnclaveInput.encode builds it.
- **Derived seed**: The first n bytes of SHAKE256(z || enclave input). The library uses it where FIPS 205 uses SK.seed for one tree or one FORS key pair.
- **Top tree**: The one tree at the highest layer. Its root is PK.root. Its seed can sign any message, so the library uses it only at key generation.
- **Second-layer tree**: A tree one layer below the top tree. The StoredKey keeps its public leaves, so signing needs its seed for a few microseconds only.
- **StoredKey**: The data that the host app saves: the enclave key handle, the public key and public tree data. It contains nothing secret.
- **SecureArena**: The protected memory block. The library locks it into RAM and puts a guard page on each side. It holds only zeros when no operation runs.
- **FORS**: The part of SLH-DSA that signs the message digest. One FORS key pair signs a small number of messages.
- **WOTS+ key pair**: A one-time key at one leaf of a tree. It signs the root of the tree below it.
- **Approval**: One Face ID, Touch ID or password check, held in an LAContext. It covers every enclave call that one operation makes.

## Start reading the code here

- `README.md`: What the library protects, what it does not protect, and what the tests showed.
- `Sources/EnclaveSLHDSA/EnclaveSLHDSA.swift`: The public API: generateKey, Signer, verify, StoredKey and ProcessHardening.
- `Sources/SLHCore/SecureSigner.swift`: slhKeygen and slhSign: the order of the requests and where each seed is wiped.
- `Sources/SLHCore/Oracle.swift`: The enclave input layout and the rule that signing cannot ask for the top-tree seed.
- `Sources/SLHCore/SecureMemory.swift`: How the SecureArena locks, guards and wipes its memory.

## Decisions and gotchas

- **Derived seeds leave the enclave**: The root secret z stays inside. Each derived seed is in the SecureArena for microseconds to milliseconds. A program that reads this memory during a signature can forge signatures.
- **The enclave answers any enclave input**: A program with the StoredKey and an Approval can ask for any derived seed, also the top-tree seed. Only the Approval rule stops this.
- **A debugger can read the SecureArena**: Locked memory does not stop a debugger. The host app must use the hardened runtime or call denyDebuggerAttach. ProcessHardening.requireProtected checks this on macOS only.
- **There is no backup**: The key cannot leave the device. If the device or its enclave is erased, the key is lost.
- **SHAKE256(z || input) is inferred for the enclave**: The tests confirm this formula for a software ML-KEM key with a known z. For the enclave key, z cannot be read, so the formula is not confirmed.
