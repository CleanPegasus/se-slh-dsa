import CryptoKit
import Foundation

func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
func bytes(_ k: SymmetricKey) -> Data { k.withUnsafeBytes { Data($0) } }
func garbage(_ n: Int, _ tag: UInt8) -> Data {
    // deterministic non-ciphertext input: SHA-256 counter stream
    var out = Data()
    var ctr: UInt32 = 0
    while out.count < n {
        var h = SHA256()
        h.update(data: Data([tag]))
        withUnsafeBytes(of: ctr.bigEndian) { h.update(bufferPointer: $0) }
        out.append(contentsOf: h.finalize())
        ctr += 1
    }
    return out.prefix(n)
}
func ms(_ body: () throws -> Void) rethrows -> Double {
    let t = DispatchTime.now().uptimeNanoseconds
    try body()
    return Double(DispatchTime.now().uptimeNanoseconds - t) / 1e6
}

print("SecureEnclave.isAvailable =", SecureEnclave.isAvailable)

// 1. Software key with a known seed: is decapsulate(garbage) == SHAKE256(z || c)?
let seed = Data((0..<64).map { UInt8($0) })
let soft = try MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil)
let c1 = garbage(1088, 1), c2 = garbage(1088, 2)
print("SOFT seed", hex(seed))
print("SOFT c1", hex(c1))
print("SOFT out1", hex(bytes(try soft.decapsulate(c1))))
print("SOFT out2", hex(bytes(try soft.decapsulate(c2))))
do { _ = try soft.decapsulate(garbage(1087, 1)); print("SOFT short ct accepted") } catch { print("SOFT short ct rejected:", error) }

// 2. Enclave ML-KEM-768 and ML-KEM-1024
do {
    let k = try SecureEnclave.MLKEM768.PrivateKey()
    print("SE768 blob bytes", k.dataRepresentation.count, "pk bytes", k.publicKey.rawRepresentation.count)
    let a = bytes(try k.decapsulate(c1)), b = bytes(try k.decapsulate(c1)), c = bytes(try k.decapsulate(c2))
    print("SE768 out bytes", a.count, "same input same output:", a == b, "| different input different output:", a != c)
    let k2 = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: k.dataRepresentation)
    print("SE768 reloaded key same output:", bytes(try k2.decapsulate(c1)) == a)
    let other = try SecureEnclave.MLKEM768.PrivateKey()
    print("SE768 other key different output:", bytes(try other.decapsulate(c1)) != a)
    // genuine ciphertext still decapsulates normally
    let enc = try k.publicKey.encapsulate()
    print("SE768 real ciphertext round-trips:", bytes(try k.decapsulate(enc.encapsulated)) == bytes(enc.sharedSecret))
    let n = 200
    let t = try ms { for i in 0..<n { _ = try k.decapsulate(garbage(1088, UInt8(i % 250))) } }
    print(String(format: "SE768 decapsulate: %.3f ms/call over %d calls", t / Double(n), n))
} catch { print("SE768 FAILED:", error) }
do {
    let k = try SecureEnclave.MLKEM1024.PrivateKey()
    let g1 = garbage(1568, 1), g2 = garbage(1568, 2)
    let a = bytes(try k.decapsulate(g1)), b = bytes(try k.decapsulate(g1)), c = bytes(try k.decapsulate(g2))
    print("SE1024 same input same output:", a == b, "| different input different output:", a != c)
    let n = 200
    let t = try ms { for _ in 0..<n { _ = try k.decapsulate(g1) } }
    print(String(format: "SE1024 decapsulate: %.3f ms/call", t / Double(n)))
} catch { print("SE1024 FAILED:", error) }

// 3. Enclave ML-DSA: deterministic or hedged?
do {
    let k = try SecureEnclave.MLDSA65.PrivateKey()
    let m = Data("probe".utf8)
    let s1 = try k.signature(for: m), s2 = try k.signature(for: m)
    print("SE MLDSA65 signature bytes", s1.count, "deterministic:", s1 == s2)
    let n = 50
    let t = try ms { for _ in 0..<n { _ = try k.signature(for: m) } }
    print(String(format: "SE MLDSA65 sign: %.3f ms/call", t / Double(n)))
} catch { print("SE MLDSA65 FAILED:", error) }

// 4. Enclave P-256 ECDH for comparison
do {
    let k = try SecureEnclave.P256.KeyAgreement.PrivateKey()
    let peer = P256.KeyAgreement.PrivateKey().publicKey
    let n = 200
    let t = try ms { for _ in 0..<n { _ = try k.sharedSecretFromKeyAgreement(with: peer) } }
    print(String(format: "SE P256 ECDH: %.3f ms/call", t / Double(n)))
} catch { print("SE P256 FAILED:", error) }
