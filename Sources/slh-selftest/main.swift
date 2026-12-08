// TEST-ONLY tool. It supplies seeds from ordinary memory so the core can be
// compared byte-for-byte with other FIPS 205 implementations, runs the oracle
// pipeline against a software ML-KEM key whose secret z is known, and has two
// helpers for testing whether another process can read protected memory.
// The library (EnclaveSLHDSA) contains none of this.

import CommonCrypto
import CryptoKit
import Darwin
import Foundation
import SLHCore

/// Standard FIPS 205 secrets: one SK.seed for everything, PRF_msg = HMAC.
struct ReferenceSource: SecureSecretSource {
    let p: ParameterSet
    let skSeed: [UInt8]
    let skPrf: [UInt8]

    func xmssTreeSeed(layer: Int, tree: UInt64, into dst: UnsafeMutableRawPointer) throws { dst.copyMemory(from: skSeed, byteCount: p.n) }
    func forsSeed(tree: UInt64, keypair: UInt32, into dst: UnsafeMutableRawPointer) throws { dst.copyMemory(from: skSeed, byteCount: p.n) }
    func randomizer(optRand: [UInt8], mPrime: [UInt8]) throws -> [UInt8] {
        let data = optRand + mPrime
        var out = [UInt8](repeating: 0, count: p.usesSHA512 ? 64 : 32)
        CCHmac(CCHmacAlgorithm(p.usesSHA512 ? kCCHmacAlgSHA512 : kCCHmacAlgSHA256), skPrf, skPrf.count, data, data.count, &out)
        return Array(out[0..<p.n])
    }
}

/// ML-KEM-768 in software, built from a known 64-byte seed (d || z).
struct SoftwareKEMOracle: RejectionOracle {
    let key: MLKEM768.PrivateKey
    func evaluate(_ input: [UInt8], into dst: UnsafeMutableRawPointer, count: Int) throws {
        try key.decapsulate(Data(input)).withUnsafeBytes { dst.copyMemory(from: $0.baseAddress!, byteCount: count) }
    }
    func bytes(_ input: [UInt8]) throws -> [UInt8] {
        try key.decapsulate(Data(input)).withUnsafeBytes { Array($0) }
    }
}

func fail(_ s: String) -> Never {
    FileHandle.standardError.write(Data((s + "\n").utf8))
    exit(1)
}

func arg(_ i: Int) -> String {
    guard CommandLine.arguments.count > i else { fail("missing argument \(i)") }
    return CommandLine.arguments[i]
}

func hexArg(_ i: Int) -> [UInt8] {
    guard let b = hexDecode(arg(i)) else { fail("argument \(i) is not hex") }
    return b
}

func paramArg(_ i: Int) -> ParameterSet {
    guard let p = ParameterSet.named(arg(i)) else { fail("unknown parameter set \(arg(i))") }
    return p
}

switch arg(1) {
case "refsig":
    // refsig <param> <sk_seed> <sk_prf> <pk_seed> <msg hex>
    let p = paramArg(2)
    let src = ReferenceSource(p: p, skSeed: hexArg(3), skPrf: hexArg(4))
    let hc = HashCtx(p, pkSeed: hexArg(5))
    let msg = hexArg(6)
    let arena = try SecureArena()
    let (root, cache, _) = try slhKeygen(hc, source: src, arena: arena)
    guard arena.readBackIsZero() else { fail("protected memory not zero after key generation") }
    let (sig, _) = try slhSign(hc, pkRoot: root, source: src, top: cache, arena: arena, message: msg)
    guard arena.readBackIsZero() else { fail("protected memory not zero after signing") }
    // Without the stored second-layer data (as keys made earlier have), the
    // signature must be the same bytes.
    let (sigOld, _) = try slhSign(hc, pkRoot: root, source: src, top: TopTreeCache(leaves: cache.leaves, wotsSignatures: cache.wotsSignatures),
                                  arena: arena, message: msg)
    guard sigOld == sig, !cache.secondLayerLeaves.isEmpty else { fail("stored second-layer data changed the signature") }
    // One worker must give the same bytes as many.
    let single = try SecureArena(lanes: 1)
    let (root1, cache1, _) = try slhKeygen(hc, source: src, arena: single)
    let (sig1, _) = try slhSign(hc, pkRoot: root1, source: src, top: cache1, arena: single, message: msg)
    guard root1 == root, cache1 == cache, sig1 == sig else { fail("result depends on the number of workers") }
    let pk = hc.pkSeed + root
    guard slhVerify(p, publicKey: pk, message: msg, signature: sig) else { fail("own verifier rejected") }
    print("pk", hexEncode(pk))
    print("sig", hexEncode(sig))

case "encoder":
    // encoder <64-byte kem seed hex>: real encoder inputs through a known-z key.
    let oracle = SoftwareKEMOracle(key: try MLKEM768.PrivateKey(seedRepresentation: Data(hexArg(2)), publicKey: nil))
    for p in ParameterSet.all {
        let pkSeed = (0..<p.n).map { UInt8(0xa0 + $0) }
        let inputs: [[UInt8]] = [
            EnclaveInput.encode(purpose: .xmssTree, p: p, pkSeed: pkSeed, layer: UInt32(p.d - 1), tree: 0),
            EnclaveInput.encode(purpose: .xmssTree, p: p, pkSeed: pkSeed, layer: 0, tree: 0x0123_4567_89ab_cdef),
            EnclaveInput.encode(purpose: .xmssTree, p: p, pkSeed: [UInt8](repeating: 0, count: p.n), layer: 0, tree: 0),
            EnclaveInput.encode(purpose: .forsKeyPair, p: p, pkSeed: pkSeed, tree: 7, keypair: 5),
            EnclaveInput.encode(purpose: .randomizer, p: p, pkSeed: pkSeed, digest: sha512(pkSeed, [0, 0, 1, 2, 3])),
        ]
        for c in inputs { print("c", hexEncode(c), "out", hexEncode(try oracle.bytes(c))) }
    }

case "softkem":
    // softkem <param> <64-byte kem seed hex> <pk_seed> <msg hex>
    // Same code path as the library, with a software key in place of the enclave.
    let p = paramArg(2)
    let oracle = SoftwareKEMOracle(key: try MLKEM768.PrivateKey(seedRepresentation: Data(hexArg(3)), publicKey: nil))
    let hc = HashCtx(p, pkSeed: hexArg(4))
    let msg = hexArg(5)
    let arena = try SecureArena()
    let top = p.d - 1

    let gen = OracleSecretSource(oracle: oracle, p: p, pkSeed: hc.pkSeed, allowTopLayer: true)
    gen.recordRequests = true
    let (root, cache, kreport) = try slhKeygen(hc, source: gen, arena: arena)
    let topRequests = gen.requests.filter { $0.purpose == .xmssTree && $0.layer == top }.count
    // The top-tree seed must be requested exactly once, and last.
    let keygenOrderOK = topRequests == 1 && gen.requests.last == OracleSecretSource.Request(purpose: .xmssTree, layer: top)
        && gen.requests.dropLast().allSatisfy { $0.purpose == .xmssTree && $0.layer == top - 1 }
    let keygenWiped = arena.readBackIsZero()

    let signer = OracleSecretSource(oracle: oracle, p: p, pkSeed: hc.pkSeed, allowTopLayer: false)
    signer.recordRequests = true
    let (sig, sreport) = try slhSign(hc, pkRoot: root, source: signer, top: cache, arena: arena, message: msg)
    let signOrderOK = !signer.requests.contains { $0.purpose == .xmssTree && $0.layer == top }
        && signer.requests.first?.purpose == .randomizer
        && signer.requests.filter { $0.purpose == .xmssTree }.map(\.layer) == Array(0..<top)
    let signWiped = arena.readBackIsZero()

    // The source itself must also refuse the top seed if asked directly.
    var refused = false
    do {
        var scratch = [UInt8](repeating: 0, count: 32)
        try scratch.withUnsafeMutableBytes { try signer.xmssTreeSeed(layer: top, tree: 0, into: $0.baseAddress!) }
    } catch SLHError.topLayerSeedRequested { refused = true }

    // A failure part-way through signing must leave nothing behind.
    struct FailingSource: SecureSecretSource {
        let inner: OracleSecretSource
        let failAtLayer: Int
        func xmssTreeSeed(layer: Int, tree: UInt64, into dst: UnsafeMutableRawPointer) throws {
            try inner.xmssTreeSeed(layer: layer, tree: tree, into: dst)
            if layer == failAtLayer { throw SLHError.badInput("injected failure") }
        }
        func forsSeed(tree: UInt64, keypair: UInt32, into dst: UnsafeMutableRawPointer) throws { try inner.forsSeed(tree: tree, keypair: keypair, into: dst) }
        func randomizer(optRand: [UInt8], mPrime: [UInt8]) throws -> [UInt8] { try inner.randomizer(optRand: optRand, mPrime: mPrime) }
    }
    var failedCleanly = false
    do {
        _ = try slhSign(hc, pkRoot: root, source: FailingSource(inner: signer, failAtLayer: 1), top: cache, arena: arena, message: msg)
    } catch SLHError.badInput { failedCleanly = arena.readBackIsZero() }

    let pk = hc.pkSeed + root
    guard slhVerify(p, publicKey: pk, message: msg, signature: sig) else { fail("own verifier rejected") }
    print("pk", hexEncode(pk))
    print("sig", hexEncode(sig))
    print("keygen_calls", gen.calls)
    print("sign_calls", signer.requests.count)
    print("keygen_top_seed_last", keygenOrderOK)
    print("sign_never_asks_top", signOrderOK && refused)
    print("wiped_after_keygen", keygenWiped)
    print("wiped_after_sign", signWiped)
    print("wiped_after_failure", failedCleanly)
    print("top_seed_ms", String(format: "%.3f", Double(kreport.topSeedExposureNanos) / 1e6))
    print("sign_seed_total_ms", String(format: "%.3f", Double(sreport.totalSeedExposureNanos) / 1e6))
    print("second_layer_seed_us", String(format: "%.1f", Double(sreport.secondLayerSeedNanos) / 1e3))
    print("second_layer_from_stored", sreport.secondLayerFromStoredData)

case "scan":
    // scan <param> <64-byte kem seed hex> <pk_seed> <msg hex> <needle^0xFF hex>...
    // Runs key generation and one signature through the software-key path,
    // then searches every writable region of this process for each needle.
    // Needles arrive XORed with 0xFF, so their plain bytes are never placed
    // in this process's memory by the test itself.
    let p = paramArg(2)
    let oracle = SoftwareKEMOracle(key: try MLKEM768.PrivateKey(seedRepresentation: Data(hexArg(3)), publicKey: nil))
    let hc = HashCtx(p, pkSeed: hexArg(4))
    let msg = hexArg(5)
    let masked: [[UInt8]] = (6..<CommandLine.arguments.count).map { hexArg($0) }
    let arena = try SecureArena()
    let (root, cache, _) = try slhKeygen(hc, source: OracleSecretSource(oracle: oracle, p: p, pkSeed: hc.pkSeed, allowTopLayer: true), arena: arena)
    let (sig, _) = try slhSign(hc, pkRoot: root, source: OracleSecretSource(oracle: oracle, p: p, pkSeed: hc.pkSeed, allowTopLayer: false),
                               top: cache, arena: arena, message: msg)
    guard slhVerify(p, publicKey: hc.pkSeed + root, message: msg, signature: sig) else { fail("own verifier rejected") }

    // Control: a random value planted in ordinary heap memory must be found.
    var planted = [UInt8](repeating: 0, count: p.n)
    _ = SecRandomCopyBytes(kSecRandomDefault, p.n, &planted)
    let control = planted.map { $0 ^ 0xFF }
    let needles = masked + [control]
    var hits = [Int](repeating: 0, count: needles.count)
    var scanned: UInt64 = 0
    var regions = 0
    let first = Set(needles.map { $0[0] })
    var address: mach_vm_address_t = 0
    let chunk = 8 << 20
    var buf = [UInt8](repeating: 0, count: chunk + 64)
    while true {
        var size: mach_vm_size_t = 0
        var info = vm_region_basic_info_data_64_t()
        var count = mach_msg_type_number_t(MemoryLayout<vm_region_basic_info_data_64_t>.size / MemoryLayout<natural_t>.size)
        var object: mach_port_t = 0
        let kr = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: Int32.self, capacity: Int(count)) {
                mach_vm_region(mach_task_self_, &address, &size, VM_REGION_BASIC_INFO_64, $0, &count, &object)
            }
        }
        if kr != KERN_SUCCESS { break }
        let writable = (info.protection & VM_PROT_WRITE) != 0 && (info.protection & VM_PROT_READ) != 0
        if writable {
            regions += 1
            var off: mach_vm_size_t = 0
            while off < size {
                let want = min(mach_vm_size_t(chunk + 64), size - off)
                var got: mach_vm_size_t = 0
                let rr = buf.withUnsafeMutableBytes {
                    mach_vm_read_overwrite(mach_task_self_, address + off, want, mach_vm_address_t(UInt(bitPattern: $0.baseAddress!)), &got)
                }
                if rr == KERN_SUCCESS, got > 0 {
                    // Skip the scan buffer itself: it holds copies of what it scans.
                    let bufStart = buf.withUnsafeBytes { UInt64(UInt(bitPattern: $0.baseAddress!)) }
                    let isSelf = address + off < bufStart + UInt64(buf.count) && bufStart < address + off + got
                    if !isSelf {
                        scanned += min(got, mach_vm_size_t(chunk))
                        let limit = Int(got)
                        buf.withUnsafeBytes { raw in
                            let b = raw.bindMemory(to: UInt8.self)
                            var i = 0
                            while i < limit {
                                let m = b[i] ^ 0xFF
                                if first.contains(m) {
                                    for (k, nd) in needles.enumerated() where nd[0] == m && i + nd.count <= limit && i < chunk {
                                        var j = 1
                                        while j < nd.count && (b[i + j] ^ 0xFF) == nd[j] { j += 1 }
                                        if j == nd.count { hits[k] += 1 }
                                    }
                                }
                                i += 1
                            }
                        }
                    }
                }
                off += mach_vm_size_t(chunk)
            }
        }
        address += size
    }
    withExtendedLifetime(planted) {}
    print("regions", regions, "bytes", scanned)
    print("control_found", hits[needles.count - 1] > 0)
    for k in 0..<masked.count { print("needle", k, "hits", hits[k]) }

case "hold":
    // hold <seconds> [deny]: keep a known 32-byte value in open protected memory.
    // Prints "pid <pid> addr <hex> value <hex>" and waits. For the read test.
    let seconds = Int(arg(2)) ?? 20
    if CommandLine.arguments.count > 3, arg(3) == "deny" {
        typealias Ptrace = @convention(c) (CInt, pid_t, UnsafeMutableRawPointer?, CInt) -> CInt
        let f = unsafeBitCast(dlsym(UnsafeMutableRawPointer(bitPattern: -2), "ptrace")!, to: Ptrace.self)
        _ = f(31, 0, nil, 0)
    }
    let canary = (0..<32).map { UInt8(0xC0 + ($0 % 16)) }
    let arena = try SecureArena()
    try arena.holdForTest(canary) { addr in
        print("pid", getpid(), "addr", String(addr, radix: 16), "value", hexEncode(canary))
        fflush(stdout)
        sleep(UInt32(seconds))
    }

case "peek":
    // peek <pid> <addr hex>: an ordinary program trying to read another
    // process's memory. Prints what it got.
    let pid = pid_t(arg(2)) ?? 0
    let addr = mach_vm_address_t(UInt64(arg(3), radix: 16) ?? 0)
    var task: mach_port_t = 0
    let kr = task_for_pid(mach_task_self_, pid, &task)
    guard kr == KERN_SUCCESS else {
        print("task_for_pid refused (kern_return \(kr)); nothing read")
        exit(0)
    }
    var buf = [UInt8](repeating: 0, count: 32)
    var got: mach_vm_size_t = 0
    let rr = buf.withUnsafeMutableBytes { mach_vm_read_overwrite(task, addr, 32, mach_vm_address_t(UInt(bitPattern: $0.baseAddress!)), &got) }
    if rr == KERN_SUCCESS { print("READ \(got) bytes:", hexEncode(buf)) } else { print("task port obtained but read failed (kern_return \(rr))") }

default:
    fail("usage: slh-selftest refsig|encoder|softkem|hold|peek ...")
}
