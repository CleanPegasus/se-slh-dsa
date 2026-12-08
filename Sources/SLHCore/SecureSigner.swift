// Key generation and signing. Every secret value lives only in a SecureArena:
//
//   seed    one n-byte seed at a time, written there directly by the source
//   work    the WOTS+/FORS secret value being hashed forward
//   ctx     the SHA-256 state while a secret is being hashed
//
// Only public values (chain ends, tree nodes, signature elements) are copied
// out into ordinary memory. The derivation is unchanged from earlier versions:
// one seed per XMSS tree and per FORS key pair, used where FIPS 205 uses
// SK.seed, so existing keys keep their public keys and signatures.

import CommonCrypto
import Foundation

/// Supplies secrets by writing them straight into protected memory.
public protocol SecureSecretSource {
    /// Write the n-byte seed of one XMSS tree to `dst`.
    func xmssTreeSeed(layer: Int, tree: UInt64, into dst: UnsafeMutableRawPointer) throws
    /// Write the n-byte seed of one FORS key pair to `dst`.
    func forsSeed(tree: UInt64, keypair: UInt32, into dst: UnsafeMutableRawPointer) throws
    /// The signature randomizer R (n bytes). Public: it is part of the signature.
    func randomizer(optRand: [UInt8], mPrime: [UInt8]) throws -> [UInt8]
}

public struct KeygenReport {
    /// Time from the top-tree seed arriving to it being wiped.
    public let topSeedExposureNanos: UInt64
    /// Most second-layer seeds present at the same moment.
    public let maxSecondLayerSeedsAtOnce: Int
}

public struct SignReport {
    /// Longest time any one seed was present during this signature.
    public let longestSeedExposureNanos: UInt64
    /// Total time some seed was present.
    public let totalSeedExposureNanos: UInt64
    /// Time the second-layer tree seed was present. This is the most
    /// powerful value handled while signing.
    public let secondLayerSeedNanos: UInt64
    /// True if the second layer came from stored public data.
    public let secondLayerFromStoredData: Bool
}

extension HashCtx {
    /// F / PRF with the input, output and hash state all inside one lane.
    /// `input` and `out` may be the same memory.
    @inline(__always)
    func fS(_ adrs: ADRS, _ input: UnsafeRawPointer, _ out: UnsafeMutableRawPointer, _ l: SecureArena.Lane) {
        l.ctx.pointee = mid256
        adrs.write(l.adrs)
        CC_SHA256_Update(l.ctx, l.adrs, 22)
        CC_SHA256_Update(l.ctx, input, CC_LONG(p.n))
        CC_SHA256_Final(l.digest, l.ctx)
        out.copyMemory(from: l.digest, byteCount: p.n)
    }

    /// One WOTS+ key pair: its public key and, if `message` is given, its
    /// signature over it. `adrs` is a WOTS_HASH address with the key pair set.
    func wotsLeaf(seed: UnsafeRawPointer, adrs: ADRS, sign message: [UInt8]?, lane: SecureArena.Lane) -> (pk: [UInt8], sig: [UInt8]) {
        let n = p.n, len = p.len
        let dgt = message.map { wotsDigits($0) }
        var skAdrs = adrs; skAdrs.setType(ADRS.wotsPrf); skAdrs.w1 = adrs.w1
        var a = adrs
        var ends = [UInt8](repeating: 0, count: len * n)
        var sig = [UInt8](repeating: 0, count: dgt == nil ? 0 : len * n)
        ends.withUnsafeMutableBytes { ep in
            sig.withUnsafeMutableBytes { sp in
                for i in 0..<len {
                    skAdrs.w2 = UInt32(i)
                    fS(skAdrs, seed, lane.work, lane)
                    a.w2 = UInt32(i)
                    let stop = dgt?[i] ?? -1
                    // The value at chain position `stop` is the signature element (public).
                    if stop == 0 { (sp.baseAddress! + i * n).copyMemory(from: lane.work, byteCount: n) }
                    var j = 0
                    while j < 15 {
                        a.w3 = UInt32(j)
                        fS(a, lane.work, lane.work, lane)
                        j += 1
                        if j == stop { (sp.baseAddress! + i * n).copyMemory(from: lane.work, byteCount: n) }
                    }
                    // The chain end is public.
                    (ep.baseAddress! + i * n).copyMemory(from: lane.work, byteCount: n)
                }
            }
        }
        var pkAdrs = adrs; pkAdrs.setType(ADRS.wotsPk); pkAdrs.w1 = adrs.w1
        return (t(pkAdrs, ends), sig)
    }

    /// Signs `message` with one WOTS+ key pair while holding the tree seed
    /// for as short a time as possible. The seed is in lane 0. Every chain's
    /// secret start value is derived first, into the arena's scratch area;
    /// the seed is then wiped; only after that are the chains walked.
    /// Returns the signature, the key pair's public key, and how long the
    /// seed was present, counted from `seedArrived`.
    func wotsSignOne(adrs: ADRS, message: [UInt8], arena: SecureArena, seedArrived: UInt64) -> (sig: [UInt8], pk: [UInt8], seedNanos: UInt64) {
        let n = p.n, len = p.len
        precondition(len * n <= SecureArena.scratchSize)
        let lane = arena.lane(0)
        let starts = arena.scratch
        var skAdrs = adrs; skAdrs.setType(ADRS.wotsPrf); skAdrs.w1 = adrs.w1
        for i in 0..<len {
            skAdrs.w2 = UInt32(i)
            fS(skAdrs, UnsafeRawPointer(lane.seed), starts + i * n, lane)
        }
        arena.wipeSeed()
        let seedNanos = nowNanos() - seedArrived

        let dgt = wotsDigits(message)
        var a = adrs
        var ends = [UInt8](repeating: 0, count: len * n)
        var sig = [UInt8](repeating: 0, count: len * n)
        ends.withUnsafeMutableBytes { ep in
            sig.withUnsafeMutableBytes { sp in
                for i in 0..<len {
                    let slot = starts + i * n
                    a.w2 = UInt32(i)
                    let stop = dgt[i]
                    if stop == 0 { (sp.baseAddress! + i * n).copyMemory(from: slot, byteCount: n) }
                    var j = 0
                    while j < 15 {
                        a.w3 = UInt32(j)
                        fS(a, UnsafeRawPointer(slot), slot, lane)
                        j += 1
                        if j == stop { (sp.baseAddress! + i * n).copyMemory(from: slot, byteCount: n) }
                    }
                    (ep.baseAddress! + i * n).copyMemory(from: slot, byteCount: n)
                }
            }
        }
        var pkAdrs = adrs; pkAdrs.setType(ADRS.wotsPk); pkAdrs.w1 = adrs.w1
        return (sig, t(pkAdrs, ends), seedNanos)
    }

    /// All leaves of one XMSS tree, on one thread, in one lane. Returns the
    /// root and the leaves (both public).
    func xmssRootInLane(layer: Int, tree: UInt64, lane: SecureArena.Lane) -> (root: [UInt8], leaves: [UInt8]) {
        var leaves = [UInt8](); leaves.reserveCapacity((1 << p.hp) * p.n)
        var a = ADRS(layer: layer, tree: tree)
        a.setType(ADRS.wotsHash)
        for i in 0..<(1 << p.hp) {
            a.w1 = UInt32(i)
            leaves += wotsLeaf(seed: UnsafeRawPointer(lane.seed), adrs: a, sign: nil, lane: lane).pk
        }
        return (xmssRoot(leaves: leaves, layer: layer, tree: tree).root, leaves)
    }

    /// All leaves of one XMSS tree, spread over the arena's lanes. The seed is
    /// in lane 0. `message(i)` is what leaf i should sign, or nil.
    func xmssTree(layer: Int, tree: UInt64, arena: SecureArena, message: (Int) -> [UInt8]?) -> (leaves: [UInt8], sigs: [[UInt8]]) {
        let n = p.n
        let count = 1 << p.hp
        let workers = min(arena.laneCount, count)
        let seed = UnsafeRawPointer(arena.lane(0).seed)
        var leaves = [UInt8](repeating: 0, count: count * n)
        var sigs = [[UInt8]](repeating: [], count: count)
        leaves.withUnsafeMutableBytes { lp in
            sigs.withUnsafeMutableBufferPointer { sp in
                let leafOut = lp, sigOut = sp
                DispatchQueue.concurrentPerform(iterations: workers) { w in
                    let lane = arena.lane(w)
                    var a = ADRS(layer: layer, tree: tree)
                    a.setType(ADRS.wotsHash)
                    var i = w
                    while i < count {
                        a.w1 = UInt32(i)
                        let r = wotsLeaf(seed: seed, adrs: a, sign: message(i), lane: lane)
                        (leafOut.baseAddress! + i * n).copyMemory(from: r.pk, byteCount: n)
                        sigOut[i] = r.sig
                        i += workers
                    }
                }
            }
        }
        return (leaves, sigs)
    }

    /// FORS signature and public key. The seed is in lane 0; `adrs` is a
    /// FORS_TREE address with tree and key pair set.
    func forsSign(md: [UInt8], adrs: ADRS, arena: SecureArena) -> (sig: [UInt8], pk: [UInt8]) {
        let n = p.n, a = p.a, k = p.k
        let indices = base2b(md, bits: a, count: k)
        let count = 1 << a
        let workers = min(arena.laneCount, k)
        let seed = UnsafeRawPointer(arena.lane(0).seed)
        var parts = [[UInt8]](repeating: [], count: k)   // revealed value + authentication path
        var roots = [[UInt8]](repeating: [], count: k)
        parts.withUnsafeMutableBufferPointer { pp in
            roots.withUnsafeMutableBufferPointer { rp in
                let partOut = pp, rootOut = rp
                DispatchQueue.concurrentPerform(iterations: workers) { w in
                    let lane = arena.lane(w)
                    var skAdrs = adrs; skAdrs.setType(ADRS.forsPrf); skAdrs.w1 = adrs.w1
                    var leafAdrs = adrs; leafAdrs.w2 = 0
                    var leaves = [UInt8](repeating: 0, count: count * n)
                    var revealed = [UInt8](repeating: 0, count: n)
                    var i = w
                    while i < k {
                        leaves.withUnsafeMutableBytes { lp in
                            for j in 0..<count {
                                let idx = UInt32((i << a) + j)
                                skAdrs.w3 = idx
                                fS(skAdrs, seed, lane.work, lane)
                                // The selected value is published in the signature.
                                if j == indices[i] { revealed.withUnsafeMutableBytes { $0.baseAddress!.copyMemory(from: lane.work, byteCount: n) } }
                                leafAdrs.w3 = idx
                                fS(leafAdrs, lane.work, lane.work, lane)
                                (lp.baseAddress! + j * n).copyMemory(from: lane.work, byteCount: n)
                            }
                        }
                        let (root, auth) = treeAuth(leaves: leaves, height: a, leafIndex: indices[i], adrs: adrs, treeNumber: i)
                        partOut[i] = revealed + auth
                        rootOut[i] = root
                        i += workers
                    }
                }
            }
        }
        var pkAdrs = adrs; pkAdrs.setType(ADRS.forsRoots); pkAdrs.w1 = adrs.w1
        return (parts.flatMap { $0 }, t(pkAdrs, roots.flatMap { $0 }))
    }
}

@inline(__always) private func nowNanos() -> UInt64 { DispatchTime.now().uptimeNanoseconds }

/// Computes PK.root and the stored top-tree data.
///
/// Order matters: every second-layer tree is finished and its seed wiped
/// before the top-tree seed is requested. The top-tree seed is the last thing
/// asked for, and it is wiped as soon as the top tree's leaves and signatures
/// have been computed.
public func slhKeygen(_ hc: HashCtx, source: SecureSecretSource, arena: SecureArena) throws -> (pkRoot: [UInt8], cache: TopTreeCache, report: KeygenReport) {
    let p = hc.p
    let top = p.d - 1
    let count = 1 << p.hp
    return try arena.withOpen {
        var childRoots = [[UInt8]](repeating: [], count: count)
        var childLeaves = [[UInt8]](repeating: [], count: count)
        var start = 0
        var maxBatch = 0
        while start < count {
            let batch = min(arena.laneCount, count - start)
            maxBatch = max(maxBatch, batch)
            for b in 0..<batch {
                try source.xmssTreeSeed(layer: top - 1, tree: UInt64(start + b), into: arena.lane(b).seed)
            }
            let base = start
            childRoots.withUnsafeMutableBufferPointer { buf in
                childLeaves.withUnsafeMutableBufferPointer { lbuf in
                    let out = buf, leavesOut = lbuf
                    DispatchQueue.concurrentPerform(iterations: batch) { b in
                        let r = hc.xmssRootInLane(layer: top - 1, tree: UInt64(base + b), lane: arena.lane(b))
                        out[base + b] = r.root
                        leavesOut[base + b] = r.leaves
                    }
                }
            }
            arena.wipe()
            start += batch
        }

        try source.xmssTreeSeed(layer: top, tree: 0, into: arena.lane(0).seed)
        let t0 = nowNanos()
        let roots = childRoots
        let (leaves, sigs) = hc.xmssTree(layer: top, tree: 0, arena: arena) { roots[$0] }
        arena.wipe()
        let exposure = nowNanos() - t0

        let root = hc.xmssRoot(leaves: leaves, layer: top, tree: 0).root
        return (root, TopTreeCache(leaves: leaves, wotsSignatures: sigs.flatMap { $0 }, secondLayerLeaves: childLeaves.flatMap { $0 }),
                KeygenReport(topSeedExposureNanos: exposure, maxSecondLayerSeedsAtOnce: maxBatch))
    }
}

/// slh_sign (pure, with context). The top XMSS layer always comes from the
/// stored public data; this function has no code path that requests the
/// top-tree seed.
public func slhSign(_ hc: HashCtx, pkRoot: [UInt8], source: SecureSecretSource, top: TopTreeCache, arena: SecureArena,
                    message: [UInt8], context: [UInt8] = [], optRand: [UInt8]? = nil) throws -> (signature: [UInt8], report: SignReport) {
    let p = hc.p
    let n = p.n
    guard context.count <= 255 else { throw SLHError.badInput("context must be at most 255 bytes") }
    guard pkRoot.count == n else { throw SLHError.badInput("PK.root must be n bytes") }
    if let r = optRand, r.count != n { throw SLHError.badInput("opt_rand must be n bytes") }
    let wlen = p.len * n
    guard top.leaves.count == (1 << p.hp) * n, top.wotsSignatures.count == (1 << p.hp) * wlen else {
        throw SLHError.badInput("stored top-tree data has the wrong size")
    }
    let treeBytes = (1 << p.hp) * n
    guard top.secondLayerLeaves.isEmpty || top.secondLayerLeaves.count == (1 << p.hp) * treeBytes else {
        throw SLHError.badInput("stored second-layer data has the wrong size")
    }
    let mPrime: [UInt8] = [0, UInt8(context.count)] + context + message

    let r = try source.randomizer(optRand: optRand ?? hc.pkSeed, mPrime: mPrime)
    guard r.count == n else { throw SLHError.badInput("randomizer must be n bytes") }
    let (md, idxTree, idxLeaf) = hc.splitDigest(hc.hMsg(r: r, pkRoot: pkRoot, mPrime: mPrime))

    return try arena.withOpen {
        var sig = r; sig.reserveCapacity(p.signatureBytes)
        var longest: UInt64 = 0, total: UInt64 = 0, secondLayer: UInt64 = 0
        let seedSlot = arena.lane(0).seed

        try source.forsSeed(tree: idxTree, keypair: UInt32(idxLeaf), into: seedSlot)
        var t0 = nowNanos()
        var fa = ADRS(layer: 0, tree: idxTree)
        fa.setType(ADRS.forsTree); fa.w1 = UInt32(idxLeaf)
        let (forsSig, forsPk) = hc.forsSign(md: md, adrs: fa, arena: arena)
        arena.wipe()
        var dt = nowNanos() - t0
        longest = max(longest, dt); total += dt
        sig += forsSig

        var root = forsPk
        var tree = idxTree
        var leaf = idxLeaf
        for layer in 0..<(p.d - 1) {
            if layer > 0 {
                leaf = Int(tree & UInt64((1 << p.hp) - 1))
                tree >>= UInt64(p.hp)
            }
            try source.xmssTreeSeed(layer: layer, tree: tree, into: seedSlot)
            t0 = nowNanos()
            if layer == p.d - 2, !top.secondLayerLeaves.isEmpty {
                // Second layer from stored public leaves: the seed is needed
                // only to derive the one key pair that signs.
                let stored = Array(top.secondLayerLeaves[(Int(tree) * treeBytes)..<((Int(tree) + 1) * treeBytes)])
                var wa = ADRS(layer: layer, tree: tree)
                wa.setType(ADRS.wotsHash); wa.w1 = UInt32(leaf)
                let one = hc.wotsSignOne(adrs: wa, message: root, arena: arena, seedArrived: t0)
                arena.wipe()
                secondLayer = one.seedNanos
                longest = max(longest, one.seedNanos); total += one.seedNanos
                // The key pair derived now must be the one stored at key generation.
                guard one.pk == Array(stored[(leaf * n)..<((leaf + 1) * n)]) else { throw SLHError.cacheMismatch }
                let (xroot, auth) = hc.xmssRoot(leaves: stored, layer: layer, tree: tree, leafIndex: leaf)
                sig += one.sig; sig += auth
                root = xroot
                continue
            }
            let signer = leaf, toSign = root
            let (leaves, sigs) = hc.xmssTree(layer: layer, tree: tree, arena: arena) { $0 == signer ? toSign : nil }
            arena.wipe()
            dt = nowNanos() - t0
            longest = max(longest, dt); total += dt
            if layer == p.d - 2 { secondLayer = dt }
            let (xroot, auth) = hc.xmssRoot(leaves: leaves, layer: layer, tree: tree, leafIndex: leaf)
            sig += sigs[leaf]; sig += auth
            root = xroot
        }

        // Top layer: stored public data only.
        let topLayer = p.d - 1
        leaf = Int(tree & UInt64((1 << p.hp) - 1))
        let wsig = Array(top.wotsSignatures[(leaf * wlen)..<((leaf + 1) * wlen)])
        var wa = ADRS(layer: topLayer, tree: 0)
        wa.setType(ADRS.wotsHash); wa.w1 = UInt32(leaf)
        // The stored signature must be over exactly the root we just computed.
        guard hc.wotsPkFromSig(wsig, root, adrs: wa) == Array(top.leaves[(leaf * n)..<((leaf + 1) * n)]) else {
            throw SLHError.cacheMismatch
        }
        let (topRoot, auth) = hc.xmssRoot(leaves: top.leaves, layer: topLayer, tree: 0, leafIndex: leaf)
        sig += wsig; sig += auth
        guard topRoot == pkRoot else { throw SLHError.cacheMismatch }
        precondition(sig.count == p.signatureBytes)
        return (sig, SignReport(longestSeedExposureNanos: longest, totalSeedExposureNanos: total,
                                secondLayerSeedNanos: secondLayer, secondLayerFromStoredData: !top.secondLayerLeaves.isEmpty))
    }
}
