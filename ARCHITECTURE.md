# Architecture

EnclaveSLHDSA is a Swift library that makes SLH-DSA (FIPS 205) signatures. The
Secure Enclave makes the root secret and never releases it. The library asks
the enclave for one derived seed per tree, hashes it in protected memory, and
wipes it.

- [How the library signs with a secret that stays in the Secure Enclave](docs/architecture/enclave-slh-dsa.md):
  where each secret lives, the key generation flow, and the signing flow.

Terms are in [GLOSSARY.md](GLOSSARY.md). Limits and test results are in [README.md](README.md).
