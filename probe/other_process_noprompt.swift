// Can a different program, run by the same user, use the enclave key handle
// from a key file? Reads the blob and asks for the top-tree seed input.
import CryptoKit
import Foundation
import LocalAuthentication

struct KF: Decodable { let enclaveKeyBlob: Data; let pkSeed: String }
let kf = try JSONDecoder().decode(KF.self, from: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1])))
var c = [UInt8](repeating: 0, count: 1088)
let tag = Array("SE-SLH-DSA v1 ML-KEM-768 reject".utf8)
c.replaceSubrange(0..<tag.count, with: tag)
c[32] = 1; c[33] = 2; c[34] = 16            // XMSS tree seed, SHA2-128f, n = 16
var i = 0
var hex = Array(kf.pkSeed.utf8)
while i < 16 { c[36 + i] = UInt8(String(decoding: hex[(2*i)..<(2*i+2)], as: UTF8.self), radix: 16)!; i += 1 }
c[71] = 21                                   // layer d-1 = 21, tree 0
do {
    let la = LAContext(); la.interactionNotAllowed = true
    let key = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: kf.enclaveKeyBlob, authenticationContext: la)
    let out = try key.decapsulate(Data(c))
    print("other program: enclave answered with", out.withUnsafeBytes { $0.count }, "bytes (not printed)")
} catch {
    print("other program: refused:", error)
}
