# Glossary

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
