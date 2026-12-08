// The tests the iPhone app runs, using the EnclaveSLHDSA library from the
// Swift package one folder up.
//
// Everything is written to Documents/run/ so it can be copied to a Mac and
// checked by independent verifiers. The app's own "self-check" lines use the
// same code that signed, so they are a sanity check, not proof.

import CryptoKit
import EnclaveSLHDSA
import Foundation
import LocalAuthentication

final class EnclaveTests {
    let log: (String) -> Void
    let runDir: URL
    private(set) var approvalsRequested = 0

    init(log: @escaping (String) -> Void) {
        self.log = log
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        runDir = docs.appendingPathComponent("run", isDirectory: true)
    }

    func resetOutput() {
        try? FileManager.default.removeItem(at: runDir)
        try? FileManager.default.createDirectory(at: runDir, withIntermediateDirectories: true)
    }

    private func now() -> UInt64 { DispatchTime.now().uptimeNanoseconds }
    private func ms(since t: UInt64) -> Double { Double(now() - t) / 1e6 }
    private func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

    private func write(_ data: Data, _ dir: URL, _ name: String) throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try data.write(to: dir.appendingPathComponent(name))
    }

    private func randomData(_ n: Int) -> Data {
        var b = [UInt8](repeating: 0, count: n)
        _ = SecRandomCopyBytes(kSecRandomDefault, n, &b)
        return Data(b)
    }

    private func approved(_ reason: String) throws -> LAContext {
        approvalsRequested += 1
        return try EnclaveSLHDSA.approvedContext(reason: reason)
    }

    /// The library's enclave input for "XMSS tree seed, SHA2-128f", built by
    /// hand from the documented layout.
    private func craftedInput(layer: UInt32, tree: UInt64) -> Data {
        var c = [UInt8](repeating: 0, count: 1088)
        let tag = Array("SE-SLH-DSA v1 ML-KEM-768 reject".utf8)
        c.replaceSubrange(0..<tag.count, with: tag)
        c[32] = 1; c[33] = 2; c[34] = 16
        for i in 0..<16 { c[36 + i] = UInt8(0xa0 + i) }
        for i in 0..<4 { c[68 + i] = UInt8(truncatingIfNeeded: layer >> UInt32(8 * (3 - i))) }
        for i in 0..<8 { c[72 + i] = UInt8(truncatingIfNeeded: tree >> UInt64(8 * (7 - i))) }
        return Data(c)
    }

    // MARK: 1. What the enclave does with a non-ciphertext

    func enclaveCheck() {
        log("== Enclave check")
        log("SecureEnclave.isAvailable: \(SecureEnclave.isAvailable)")
        let prot = EnclaveSLHDSA.ProcessHardening.assess()
        log("debugger attached: \(prot.debuggerAttached); library can tell if this build is debuggable: \(prot.protectedFromDebuggers != nil)")
        let c1 = craftedInput(layer: 21, tree: 0), c2 = craftedInput(layer: 0, tree: 1)
        func out(_ k: SymmetricKey) -> Data { k.withUnsafeBytes { Data($0) } }

        // Software ML-KEM with a known seed, against a value computed on a Mac
        // as SHAKE256(z || input). This tests CryptoKit, not the enclave.
        do {
            let soft = try MLKEM768.PrivateKey(seedRepresentation: Data((0..<64).map { UInt8($0) }), publicKey: nil)
            let want = "f8ad1cabbbd61f80e441b96cd6089725008867787091e31587dc0fe7877ba6db"
            log("software ML-KEM equals SHAKE256(z||input): \(hex(out(try soft.decapsulate(c1))) == want)")
        } catch { log("software ML-KEM FAILED: \(error)") }

        do {
            let key = try SecureEnclave.MLKEM768.PrivateKey()
            let a = out(try key.decapsulate(c1)), b = out(try key.decapsulate(c1)), c = out(try key.decapsulate(c2))
            log("enclave: same input, same output: \(a == b)")
            log("enclave: different input, different output: \(a != c)")
            let again = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: key.dataRepresentation)
            log("enclave: reloaded key, same output: \(out(try again.decapsulate(c1)) == a)")
            let n = 200
            let t = now()
            for i in 0..<n { _ = try key.decapsulate(craftedInput(layer: 0, tree: UInt64(i))) }
            log(String(format: "enclave: %.2f ms per call over %d calls", ms(since: t) / Double(n), n))
        } catch { log("enclave ML-KEM FAILED: \(error)") }
    }

    // MARK: 2. Key generation and signing through the library

    private func makeKey(_ ps: EnclaveSLHDSA.ParameterSet, gated: Bool, dir: URL) throws -> EnclaveSLHDSA.StoredKey {
        let ctx = gated ? try approved("create a \(ps.rawValue) signing key") : EnclaveSLHDSA.silentContext()
        let t = now()
        let (key, report) = try EnclaveSLHDSA.generateKey(ps, requireUserPresence: gated, authenticationContext: ctx)
        try write(Data(hex(key.publicKey).utf8), dir, "pk.hex")
        log(String(format: "%@ key created: %.0f ms, %d enclave calls; top-tree seed in locked memory for %.2f ms",
                   ps.rawValue, ms(since: t), report.enclaveCalls, report.topSeedExposure * 1000))
        return key
    }

    private func signAll(_ key: EnclaveSLHDSA.StoredKey, context ctx: LAContext, messages: [Data], dir: URL) throws -> Int {
        let signer = try EnclaveSLHDSA.Signer(key: key, authenticationContext: ctx)
        for (i, msg) in messages.enumerated() {
            let t = now()
            let sig = try signer.sign(msg)
            let took = ms(since: t)
            let ok = EnclaveSLHDSA.verify(signature: sig, message: msg, publicKey: key.publicKey, parameterSet: signer.parameterSet)
            try write(msg, dir, "m\(i + 1).bin")
            try write(sig, dir, "m\(i + 1).sig")
            let r = signer.lastReport!
            log(String(format: "  message %d (%d B): signature %d B, %.0f ms, %d enclave calls, second-layer seed %.1f us, all seeds %.2f ms, wiped %@, self-check %@",
                       i + 1, msg.count, sig.count, took, r.enclaveCalls, r.secondLayerSeedExposure * 1e6, r.totalSeedExposure * 1000,
                       signer.protectedMemoryIsZero() ? "yes" : "NO (FAILED)", ok ? "ok" : "FAILED"))
        }
        return signer.enclaveCalls
    }

    func plainSigning(_ ps: EnclaveSLHDSA.ParameterSet) {
        log("== \(ps.rawValue), no approval required")
        do {
            let dir = runDir.appendingPathComponent(ps.rawValue)
            let key = try makeKey(ps, gated: false, dir: dir)
            _ = try signAll(key, context: EnclaveSLHDSA.silentContext(), messages: [Data(), Data("Hello, world!".utf8), randomData(4096)], dir: dir)
        } catch { log("FAILED: \(error)") }
    }

    // MARK: 3. One approval for a batch

    func gatedBatch(_ ps: EnclaveSLHDSA.ParameterSet) {
        log("== \(ps.rawValue), key that needs Face ID or the passcode")
        do {
            let dir = runDir.appendingPathComponent(ps.rawValue + "-gated")
            let start = approvalsRequested
            let key = try makeKey(ps, gated: true, dir: dir)
            log("approval prompts for key creation: \(approvalsRequested - start)")

            // Without an approval, and with prompts forbidden, the enclave must refuse.
            do {
                _ = try signAll(key, context: EnclaveSLHDSA.silentContext(), messages: [Data([1, 2, 3])], dir: dir.appendingPathComponent("must-not-exist"))
                log("no approval: signing went through (WRONG)")
            } catch { log("no approval: refused (\((error as NSError).domain) \((error as NSError).code))") }

            let messages = (1...5).map { randomData(200 * $0) }
            let before = approvalsRequested
            let t0 = now()
            let ctx = try approved("sign \(messages.count) messages with a \(ps.rawValue) key")
            let t1 = now()
            let calls = try signAll(key, context: ctx, messages: messages, dir: dir)
            log(String(format: "%d signatures, %d enclave calls, %d approval prompt(s); %.0f ms signing after %.0f ms waiting for approval",
                       messages.count, calls, approvalsRequested - before, ms(since: t1), Double(t1 - t0) / 1e6))
        } catch { log("FAILED: \(error)") }
    }
}
