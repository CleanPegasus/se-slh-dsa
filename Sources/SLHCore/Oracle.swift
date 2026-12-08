// Deriving SLH-DSA secrets from an ML-KEM "implicit rejection" oracle.
//
// FIPS 203 decapsulation of a byte string that is not a valid ciphertext
// returns J(z || c) = SHAKE256(z || c)[0..32], where z is a 32-byte secret
// stored inside the decapsulation key. With the key held in the Secure
// Enclave, that is a keyed hash whose key never leaves the chip.

import Foundation

/// Anything that maps a 1088-byte input to 32 secret-keyed bytes and writes
/// the first `count` of them to `dst`.
public protocol RejectionOracle {
    func evaluate(_ input: [UInt8], into dst: UnsafeMutableRawPointer, count: Int) throws
}

/// Fixed-layout, injective encoding of "which secret do I want" into an
/// ML-KEM-768 ciphertext-sized input.
///
///   offset  size  field
///        0    32  ASCII tag, zero padded
///       32     1  purpose (1 = XMSS tree seed, 2 = FORS key pair seed, 3 = randomizer)
///       33     1  parameter set id
///       34     1  n
///       35     1  zero
///       36    32  PK.seed, zero padded to 32 bytes
///       68     4  layer, big-endian
///       72     8  tree index, big-endian
///       80     4  key pair index, big-endian
///       84    64  SHA-512(opt_rand || M') for the randomizer, else zero
///      148   940  zero
public enum EnclaveInput {
    public static let size = 1088
    public static let tag = Array("SE-SLH-DSA v1 ML-KEM-768 reject".utf8)

    public enum Purpose: UInt8 {
        case xmssTree = 1, forsKeyPair = 2, randomizer = 3
    }

    public static func encode(purpose: Purpose, p: ParameterSet, pkSeed: [UInt8],
                              layer: UInt32 = 0, tree: UInt64 = 0, keypair: UInt32 = 0,
                              digest: [UInt8] = []) -> [UInt8] {
        precondition(tag.count <= 32 && pkSeed.count == p.n && (digest.isEmpty || digest.count == 64))
        var c = [UInt8](repeating: 0, count: size)
        c.replaceSubrange(0..<tag.count, with: tag)
        c[32] = purpose.rawValue
        c[33] = p.id
        c[34] = UInt8(p.n)
        c.replaceSubrange(36..<(36 + pkSeed.count), with: pkSeed)
        for i in 0..<4 { c[68 + i] = UInt8(truncatingIfNeeded: layer >> UInt32(8 * (3 - i))) }
        for i in 0..<8 { c[72 + i] = UInt8(truncatingIfNeeded: tree >> UInt64(8 * (7 - i))) }
        for i in 0..<4 { c[80 + i] = UInt8(truncatingIfNeeded: keypair >> UInt32(8 * (3 - i))) }
        if !digest.isEmpty { c.replaceSubrange(84..<148, with: digest) }
        return c
    }
}

/// A `SecureSecretSource` whose every secret is one oracle call, written
/// directly to wherever the signer asked for it.
public final class OracleSecretSource: SecureSecretSource {
    public struct Request: Equatable {
        public let purpose: EnclaveInput.Purpose
        public let layer: Int
        public init(purpose: EnclaveInput.Purpose, layer: Int) {
            self.purpose = purpose
            self.layer = layer
        }
    }

    let oracle: RejectionOracle
    let p: ParameterSet
    let pkSeed: [UInt8]
    /// Only key generation may ask for the top tree's seed.
    public let allowTopLayer: Bool
    public private(set) var calls = 0
    /// What was asked for, in order. Kept only when `recordRequests` is set.
    public private(set) var requests: [Request] = []
    public var recordRequests = false

    public init(oracle: RejectionOracle, p: ParameterSet, pkSeed: [UInt8], allowTopLayer: Bool) {
        self.oracle = oracle
        self.p = p
        self.pkSeed = pkSeed
        self.allowTopLayer = allowTopLayer
    }

    private func note(_ purpose: EnclaveInput.Purpose, _ layer: Int) {
        calls += 1
        if recordRequests { requests.append(Request(purpose: purpose, layer: layer)) }
    }

    public func xmssTreeSeed(layer: Int, tree: UInt64, into dst: UnsafeMutableRawPointer) throws {
        if layer == p.d - 1 && !allowTopLayer { throw SLHError.topLayerSeedRequested }
        let c = EnclaveInput.encode(purpose: .xmssTree, p: p, pkSeed: pkSeed, layer: UInt32(layer), tree: tree)
        try oracle.evaluate(c, into: dst, count: p.n)
        note(.xmssTree, layer)
    }

    public func forsSeed(tree: UInt64, keypair: UInt32, into dst: UnsafeMutableRawPointer) throws {
        let c = EnclaveInput.encode(purpose: .forsKeyPair, p: p, pkSeed: pkSeed, tree: tree, keypair: keypair)
        try oracle.evaluate(c, into: dst, count: p.n)
        note(.forsKeyPair, 0)
    }

    public func randomizer(optRand: [UInt8], mPrime: [UInt8]) throws -> [UInt8] {
        let c = EnclaveInput.encode(purpose: .randomizer, p: p, pkSeed: pkSeed, digest: sha512(optRand, mPrime))
        var r = [UInt8](repeating: 0, count: p.n)
        try r.withUnsafeMutableBytes { try oracle.evaluate(c, into: $0.baseAddress!, count: p.n) }
        note(.randomizer, 0)
        return r
    }
}

// MARK: - Hex helpers

public func hexEncode(_ b: [UInt8]) -> String {
    let digits = Array("0123456789abcdef".utf8)
    var out = [UInt8](); out.reserveCapacity(b.count * 2)
    for x in b { out.append(digits[Int(x >> 4)]); out.append(digits[Int(x & 15)]) }
    return String(decoding: out, as: UTF8.self)
}

public func hexDecode(_ s: String) -> [UInt8]? {
    let u = Array(s.utf8)
    guard u.count % 2 == 0 else { return nil }
    func v(_ c: UInt8) -> UInt8? {
        switch c {
        case 48...57: return c - 48
        case 97...102: return c - 87
        case 65...70: return c - 55
        default: return nil
        }
    }
    var out = [UInt8](); out.reserveCapacity(u.count / 2)
    var i = 0
    while i < u.count {
        guard let a = v(u[i]), let b = v(u[i + 1]) else { return nil }
        out.append(a << 4 | b)
        i += 2
    }
    return out
}
