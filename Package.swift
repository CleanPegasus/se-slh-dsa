// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "se-slh-dsa",
    platforms: [.macOS("26.0"), .iOS("26.0")],
    products: [
        // The library: generate a key, sign, verify.
        .library(name: "EnclaveSLHDSA", targets: ["EnclaveSLHDSA"]),
    ],
    targets: [
        // FIPS 205 algorithms (SHA2 parameter sets), protected memory, and
        // signing from a pluggable source of secrets. Not a product.
        .target(name: "SLHCore"),
        // Public API. Its only source of secrets is the Secure Enclave.
        .target(name: "EnclaveSLHDSA", dependencies: ["SLHCore"]),
        // Command-line signer built on the library.
        .executableTarget(name: "se-slh-dsa", dependencies: ["EnclaveSLHDSA"]),
        // Test-only tool: in-memory seeds and a software ML-KEM key, used to
        // check the core against other implementations. Never for real keys.
        .executableTarget(name: "slh-selftest", dependencies: ["SLHCore"]),
    ]
)
