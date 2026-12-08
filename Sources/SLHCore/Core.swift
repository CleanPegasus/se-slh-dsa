// SLH-DSA (FIPS 205), SHA2 parameter sets: parameters, addresses, the public
// hashing, and verification. Nothing in this file touches secret values; all
// secret handling is in SecureMemory.swift and SecureSigner.swift.

import CommonCrypto
import Foundation

// MARK: - Parameter sets

public struct ParameterSet: Sendable, Equatable {
    public let name: String
    public let id: UInt8
    public let n: Int, h: Int, d: Int, hp: Int, a: Int, k: Int, m: Int

    /// WOTS+ chains (w = 16): len1 = 2n, len2 = 3.
    public var len: Int { 2 * n + 3 }
    public var signatureBytes: Int { n * (1 + k * (1 + a) + h + d * len) }
    public var publicKeyBytes: Int { 2 * n }
    /// Security categories 3 and 5 use SHA-512 for H, T_l and H_msg.
    public var usesSHA512: Bool { n > 16 }

    public static let all: [ParameterSet] = [
        ParameterSet(name: "SLH-DSA-SHA2-128s", id: 1, n: 16, h: 63, d: 7, hp: 9, a: 12, k: 14, m: 30),
        ParameterSet(name: "SLH-DSA-SHA2-128f", id: 2, n: 16, h: 66, d: 22, hp: 3, a: 6, k: 33, m: 34),
        ParameterSet(name: "SLH-DSA-SHA2-192s", id: 3, n: 24, h: 63, d: 7, hp: 9, a: 14, k: 17, m: 39),
        ParameterSet(name: "SLH-DSA-SHA2-192f", id: 4, n: 24, h: 66, d: 22, hp: 3, a: 8, k: 33, m: 42),
        ParameterSet(name: "SLH-DSA-SHA2-256s", id: 5, n: 32, h: 64, d: 8, hp: 8, a: 14, k: 22, m: 47),
        ParameterSet(name: "SLH-DSA-SHA2-256f", id: 6, n: 32, h: 68, d: 17, hp: 4, a: 9, k: 35, m: 49),
    ]

    public static func named(_ s: String) -> ParameterSet? {
        let want = s.lowercased()
        return all.first { $0.name.lowercased() == want || $0.name.lowercased().hasSuffix("-" + want) }
    }
}

public enum SLHError: Error, CustomStringConvertible {
    case topLayerSeedRequested
    case cacheMismatch
    case rootMismatch
    case memory(String)
    case badInput(String)

    public var description: String {
        switch self {
        case .topLayerSeedRequested: return "the top-tree seed was requested while signing; it must only be used at key generation"
        case .cacheMismatch: return "the stored tree data does not match this enclave key"
        case .rootMismatch: return "internal error: computed root differs from the public key"
        case .memory(let s): return "protected memory: \(s)"
        case .badInput(let s): return s
        }
    }
}

// MARK: - Addresses

struct ADRS {
    static let wotsHash: UInt32 = 0, wotsPk: UInt32 = 1, tree: UInt32 = 2
    static let forsTree: UInt32 = 3, forsRoots: UInt32 = 4, wotsPrf: UInt32 = 5, forsPrf: UInt32 = 6

    var layer: UInt32 = 0
    var tree: UInt64 = 0
    var type: UInt32 = 0
    var w1: UInt32 = 0  // key pair address
    var w2: UInt32 = 0  // chain address / tree height
    var w3: UInt32 = 0  // hash address / tree index

    init(layer: Int = 0, tree: UInt64 = 0) {
        self.layer = UInt32(layer)
        self.tree = tree
    }

    /// setTypeAndClear
    @inline(__always) mutating func setType(_ t: UInt32) {
        type = t; w1 = 0; w2 = 0; w3 = 0
    }

    /// The 22-byte compressed address used by the SHA2 parameter sets.
    @inline(__always) func write(_ p: UnsafeMutablePointer<UInt8>) {
        p[0] = UInt8(truncatingIfNeeded: layer)
        var t = tree
        var i = 8
        while i >= 1 { p[i] = UInt8(truncatingIfNeeded: t); t >>= 8; i -= 1 }
        p[9] = UInt8(truncatingIfNeeded: type)
        ADRS.put32(w1, p + 10); ADRS.put32(w2, p + 14); ADRS.put32(w3, p + 18)
    }

    @inline(__always) static func put32(_ v: UInt32, _ p: UnsafeMutablePointer<UInt8>) {
        p[0] = UInt8(truncatingIfNeeded: v >> 24); p[1] = UInt8(truncatingIfNeeded: v >> 16)
        p[2] = UInt8(truncatingIfNeeded: v >> 8); p[3] = UInt8(truncatingIfNeeded: v)
    }
}

// MARK: - Plain hashes

public func sha256(_ parts: [UInt8]...) -> [UInt8] {
    var c = CC_SHA256_CTX(); CC_SHA256_Init(&c)
    for p in parts { CC_SHA256_Update(&c, p, CC_LONG(p.count)) }
    var out = [UInt8](repeating: 0, count: 32)
    CC_SHA256_Final(&out, &c)
    return out
}

public func sha512(_ parts: [UInt8]...) -> [UInt8] {
    var c = CC_SHA512_CTX(); CC_SHA512_Init(&c)
    for p in parts { CC_SHA512_Update(&c, p, CC_LONG(p.count)) }
    var out = [UInt8](repeating: 0, count: 64)
    CC_SHA512_Final(&out, &c)
    return out
}

func mgf1(_ seed: [UInt8], length: Int, sha512 big: Bool) -> [UInt8] {
    var out = [UInt8]()
    var counter: UInt32 = 0
    while out.count < length {
        let c: [UInt8] = [UInt8(counter >> 24), UInt8((counter >> 16) & 0xff), UInt8((counter >> 8) & 0xff), UInt8(counter & 0xff)]
        out += big ? sha512(seed, c) : sha256(seed, c)
        counter += 1
    }
    return Array(out[0..<length])
}

/// base_2b: `count` integers of `bits` bits each, read big-endian from `x`.
func base2b(_ x: [UInt8], bits: Int, count: Int) -> [Int] {
    var out = [Int](); out.reserveCapacity(count)
    var acc = 0, have = 0, pos = 0
    for _ in 0..<count {
        while have < bits { acc = (acc << 8) | Int(x[pos]); pos += 1; have += 8 }
        have -= bits
        out.append((acc >> have) & ((1 << bits) - 1))
        acc &= (1 << have) - 1
    }
    return out
}

// MARK: - Tweakable hashes bound to one PK.seed

public struct HashCtx {
    public let p: ParameterSet
    public let pkSeed: [UInt8]
    /// SHA-256 state after PK.seed || 0^(64-n); SHA-512 state after PK.seed || 0^(128-n).
    let mid256: CC_SHA256_CTX
    let mid512: CC_SHA512_CTX

    public init(_ p: ParameterSet, pkSeed: [UInt8]) {
        precondition(pkSeed.count == p.n, "PK.seed must be n bytes")
        self.p = p
        self.pkSeed = pkSeed
        var c = CC_SHA256_CTX(); CC_SHA256_Init(&c)
        let b256 = pkSeed + [UInt8](repeating: 0, count: 64 - p.n)
        CC_SHA256_Update(&c, b256, 64)
        mid256 = c
        var c5 = CC_SHA512_CTX(); CC_SHA512_Init(&c5)
        let b512 = pkSeed + [UInt8](repeating: 0, count: 128 - p.n)
        CC_SHA512_Update(&c5, b512, 128)
        mid512 = c5
    }

    /// F and PRF: Trunc_n(SHA-256(PK.seed || pad || ADRSc || input)), input is n bytes.
    /// `input` and `out` may be the same memory.
    @inline(__always)
    func f(_ adrs: ADRS, _ input: UnsafeRawPointer, _ out: UnsafeMutableRawPointer) {
        var c = mid256
        let n = p.n
        withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 22 + 32) { buf in
            let b = buf.baseAddress!
            adrs.write(b)
            CC_SHA256_Update(&c, b, 22)
            CC_SHA256_Update(&c, input, CC_LONG(n))
            CC_SHA256_Final(b + 22, &c)
            out.copyMemory(from: b + 22, byteCount: n)
        }
    }

    /// H and T_l: SHA-256 for category 1, SHA-512 for categories 3 and 5.
    func t(_ adrs: ADRS, _ input: [UInt8]) -> [UInt8] {
        var ac = [UInt8](repeating: 0, count: 22)
        ac.withUnsafeMutableBufferPointer { adrs.write($0.baseAddress!) }
        if p.usesSHA512 {
            var c = mid512
            var out = [UInt8](repeating: 0, count: 64)
            CC_SHA512_Update(&c, ac, 22)
            CC_SHA512_Update(&c, input, CC_LONG(input.count))
            CC_SHA512_Final(&out, &c)
            return Array(out[0..<p.n])
        } else {
            var c = mid256
            var out = [UInt8](repeating: 0, count: 32)
            CC_SHA256_Update(&c, ac, 22)
            CC_SHA256_Update(&c, input, CC_LONG(input.count))
            CC_SHA256_Final(&out, &c)
            return Array(out[0..<p.n])
        }
    }

    func hMsg(r: [UInt8], pkRoot: [UInt8], mPrime: [UInt8]) -> [UInt8] {
        let inner = p.usesSHA512 ? sha512(r, pkSeed, pkRoot, mPrime) : sha256(r, pkSeed, pkRoot, mPrime)
        return mgf1(r + pkSeed + inner, length: p.m, sha512: p.usesSHA512)
    }

    // MARK: WOTS+

    @inline(__always)
    func chain(_ x: UnsafeMutableRawPointer, start: Int, steps: Int, adrs: inout ADRS) {
        var j = start
        let end = start + steps
        while j < end { adrs.w3 = UInt32(j); f(adrs, x, x); j += 1 }
    }

    /// Message digits followed by the three checksum digits (w = 16).
    func wotsDigits(_ m: [UInt8]) -> [Int] {
        var dgt = [Int](); dgt.reserveCapacity(p.len)
        var csum = 0
        for b in m {
            let hi = Int(b >> 4), lo = Int(b & 15)
            dgt.append(hi); dgt.append(lo)
            csum += (15 - hi) + (15 - lo)
        }
        csum <<= 4
        dgt.append((csum >> 12) & 15); dgt.append((csum >> 8) & 15); dgt.append((csum >> 4) & 15)
        return dgt
    }

    func wotsPkFromSig(_ sig: [UInt8], _ m: [UInt8], adrs: ADRS) -> [UInt8] {
        let n = p.n, len = p.len
        let dgt = wotsDigits(m)
        var a = adrs
        var tmp = sig
        tmp.withUnsafeMutableBytes { tp in
            for i in 0..<len {
                a.w2 = UInt32(i)
                chain(tp.baseAddress! + i * n, start: dgt[i], steps: 15 - dgt[i], adrs: &a)
            }
        }
        var pkAdrs = adrs; pkAdrs.setType(ADRS.wotsPk); pkAdrs.w1 = adrs.w1
        return t(pkAdrs, tmp)
    }

    // MARK: Merkle trees

    /// Root and authentication path of a binary tree over `leaves`.
    /// `adrs` has its type set (TREE or FORS_TREE); `treeNumber` offsets the
    /// node index, which FORS needs because its k trees share one index space.
    func treeAuth(leaves: [UInt8], height: Int, leafIndex: Int, adrs: ADRS, treeNumber: Int = 0) -> (root: [UInt8], auth: [UInt8]) {
        let n = p.n
        var level = leaves
        var idx = leafIndex
        var auth = [UInt8](); auth.reserveCapacity(height * n)
        var a = adrs
        for z in 0..<height {
            let sib = idx ^ 1
            auth += level[(sib * n)..<(sib * n + n)]
            let count = level.count / n / 2
            var next = [UInt8](); next.reserveCapacity(count * n)
            a.w2 = UInt32(z + 1)
            let off = treeNumber << (height - (z + 1))
            for i in 0..<count {
                a.w3 = UInt32(off + i)
                next += t(a, Array(level[(2 * i * n)..<((2 * i + 2) * n)]))
            }
            level = next
            idx >>= 1
        }
        return (level, auth)
    }

    /// Climb from a leaf to the root using an authentication path (verifier side).
    func climb(node start: [UInt8], auth: ArraySlice<UInt8>, height: Int, leafIndex: Int, adrs: ADRS, firstIndex: UInt32) -> [UInt8] {
        let n = p.n
        var node = start
        var a = adrs
        a.w3 = firstIndex
        let base = auth.startIndex
        for j in 0..<height {
            a.w2 = UInt32(j + 1)
            let sibling = Array(auth[(base + j * n)..<(base + (j + 1) * n)])
            if (leafIndex >> j) & 1 == 0 {
                a.w3 = a.w3 / 2
                node = t(a, node + sibling)
            } else {
                a.w3 = (a.w3 - 1) / 2
                node = t(a, sibling + node)
            }
        }
        return node
    }

    // MARK: XMSS

    func xmssRoot(leaves: [UInt8], layer: Int, tree: UInt64, leafIndex: Int = 0) -> (root: [UInt8], auth: [UInt8]) {
        var ta = ADRS(layer: layer, tree: tree)
        ta.setType(ADRS.tree)
        return treeAuth(leaves: leaves, height: p.hp, leafIndex: leafIndex, adrs: ta)
    }

    func xmssPkFromSig(leafIndex: Int, sig: ArraySlice<UInt8>, _ m: [UInt8], layer: Int, tree: UInt64) -> [UInt8] {
        let wlen = p.len * p.n
        var wa = ADRS(layer: layer, tree: tree)
        wa.setType(ADRS.wotsHash); wa.w1 = UInt32(leafIndex)
        let node0 = wotsPkFromSig(Array(sig[sig.startIndex..<(sig.startIndex + wlen)]), m, adrs: wa)
        var ta = ADRS(layer: layer, tree: tree)
        ta.setType(ADRS.tree)
        return climb(node: node0, auth: sig[(sig.startIndex + wlen)...], height: p.hp, leafIndex: leafIndex, adrs: ta, firstIndex: UInt32(leafIndex))
    }

    // MARK: FORS

    func forsPkFromSig(sig: ArraySlice<UInt8>, md: [UInt8], adrs: ADRS) -> [UInt8] {
        let n = p.n, a = p.a, k = p.k
        let indices = base2b(md, bits: a, count: k)
        var roots = [UInt8](); roots.reserveCapacity(k * n)
        let base = sig.startIndex
        for i in 0..<k {
            let off = base + i * (a + 1) * n
            var leafAdrs = adrs
            leafAdrs.w2 = 0
            leafAdrs.w3 = UInt32((i << a) + indices[i])
            var node = [UInt8](repeating: 0, count: n)
            let sk = Array(sig[off..<(off + n)])
            sk.withUnsafeBytes { sp in node.withUnsafeMutableBytes { np in f(leafAdrs, sp.baseAddress!, np.baseAddress!) } }
            roots += climb(node: node, auth: sig[(off + n)..<(off + (a + 1) * n)], height: a, leafIndex: indices[i], adrs: adrs, firstIndex: leafAdrs.w3)
        }
        var pkAdrs = adrs; pkAdrs.setType(ADRS.forsRoots); pkAdrs.w1 = adrs.w1
        return t(pkAdrs, roots)
    }

    // MARK: Message digest split

    func splitDigest(_ digest: [UInt8]) -> (md: [UInt8], idxTree: UInt64, idxLeaf: Int) {
        let mdLen = (p.k * p.a + 7) / 8
        let treeBits = p.h - p.h / p.d
        let treeLen = (treeBits + 7) / 8
        let leafBits = p.h / p.d
        let leafLen = (leafBits + 7) / 8
        var t: UInt64 = 0
        for b in digest[mdLen..<(mdLen + treeLen)] { t = (t << 8) | UInt64(b) }
        if treeBits < 64 { t &= (UInt64(1) << UInt64(treeBits)) - 1 }
        var l = 0
        for b in digest[(mdLen + treeLen)..<(mdLen + treeLen + leafLen)] { l = (l << 8) | Int(b) }
        l &= (1 << leafBits) - 1
        return (Array(digest[0..<mdLen]), t, l)
    }
}

// MARK: - Top-tree data stored with the key

/// Public data about the top XMSS tree, computed once at key generation, so
/// that signing never needs the top tree's secret seed again.
public struct TopTreeCache: Equatable {
    /// 2^h' WOTS+ public keys (the leaves of the top tree), n bytes each.
    public var leaves: [UInt8]
    /// For each top leaf i: its WOTS+ signature over the root of tree (d-2, i).
    public var wotsSignatures: [UInt8]
    /// Optional: the leaves of every second-layer tree, tree 0 first
    /// (2^h' trees of 2^h' leaves, n bytes each). Public data. With it,
    /// signing needs a second-layer seed only long enough to derive the one
    /// key pair that signs. Empty means "not stored".
    public var secondLayerLeaves: [UInt8]

    public init(leaves: [UInt8], wotsSignatures: [UInt8], secondLayerLeaves: [UInt8] = []) {
        self.leaves = leaves
        self.wotsSignatures = wotsSignatures
        self.secondLayerLeaves = secondLayerLeaves
    }
}

// MARK: - Verification

/// slh_verify (pure, with context). `publicKey` is PK.seed || PK.root.
public func slhVerify(_ p: ParameterSet, publicKey: [UInt8], message: [UInt8], context: [UInt8] = [], signature sig: [UInt8]) -> Bool {
    guard publicKey.count == 2 * p.n, sig.count == p.signatureBytes, context.count <= 255 else { return false }
    let n = p.n
    let hc = HashCtx(p, pkSeed: Array(publicKey[0..<n]))
    let pkRoot = Array(publicKey[n...])
    let mPrime: [UInt8] = [0, UInt8(context.count)] + context + message
    let r = Array(sig[0..<n])
    let (md, idxTree, idxLeaf) = hc.splitDigest(hc.hMsg(r: r, pkRoot: pkRoot, mPrime: mPrime))

    let forsLen = p.k * (p.a + 1) * n
    var fa = ADRS(layer: 0, tree: idxTree)
    fa.setType(ADRS.forsTree); fa.w1 = UInt32(idxLeaf)
    var node = hc.forsPkFromSig(sig: sig[n..<(n + forsLen)], md: md, adrs: fa)

    let xlen = (p.len + p.hp) * n
    var tree = idxTree
    var leaf = idxLeaf
    for layer in 0..<p.d {
        if layer > 0 {
            leaf = Int(tree & UInt64((1 << p.hp) - 1))
            tree >>= UInt64(p.hp)
        }
        let off = n + forsLen + layer * xlen
        node = hc.xmssPkFromSig(leafIndex: leaf, sig: sig[off..<(off + xlen)], node, layer: layer, tree: tree)
    }
    return node == pkRoot
}
