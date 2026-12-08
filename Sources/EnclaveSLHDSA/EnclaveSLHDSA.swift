// EnclaveSLHDSA: SLH-DSA (FIPS 205) signatures whose root secret is generated
// in the Secure Enclave and never leaves it.
//
//     let ctx = try EnclaveSLHDSA.approvedContext(reason: "create a signing key")
//     let (key, _) = try EnclaveSLHDSA.generateKey(.sha2_128s, authenticationContext: ctx)
//     // store `key` anywhere: it contains nothing secret
//
//     let signer = try EnclaveSLHDSA.Signer(key: key, authenticationContext: ctx)
//     let signature = try signer.sign(message)
//     EnclaveSLHDSA.verify(signature: signature, message: message,
//                          publicKey: key.publicKey, parameterSet: key.parameterSet)
//
// What is and is not protected is described in the README. In short: the root
// secret never leaves the enclave; seeds derived from it are in locked,
// guarded memory for a few milliseconds per signature; and the security of
// that memory against other processes depends on how the host app is signed.

import CryptoKit
import Foundation
import LocalAuthentication
import SLHCore

public enum EnclaveSLHDSA {

    // MARK: Types

    public enum ParameterSet: String, CaseIterable, Codable, Sendable {
        case sha2_128s = "SLH-DSA-SHA2-128s"
        case sha2_128f = "SLH-DSA-SHA2-128f"
        case sha2_192s = "SLH-DSA-SHA2-192s"
        case sha2_192f = "SLH-DSA-SHA2-192f"
        case sha2_256s = "SLH-DSA-SHA2-256s"
        case sha2_256f = "SLH-DSA-SHA2-256f"

        var core: SLHCore.ParameterSet { SLHCore.ParameterSet.named(rawValue)! }
        public var signatureSize: Int { core.signatureBytes }
        public var publicKeySize: Int { core.publicKeyBytes }
    }

    public enum Failure: Error, CustomStringConvertible {
        case enclaveUnavailable
        case invalidStoredKey(String)
        case approvalDenied(String)
        case selfCheckFailed
        case processNotProtected(String)

        public var description: String {
            switch self {
            case .enclaveUnavailable: return "no Secure Enclave available; there is no software fallback"
            case .invalidStoredKey(let s): return "stored key is not usable: \(s)"
            case .approvalDenied(let s): return "approval was not given: \(s)"
            case .selfCheckFailed: return "the signature produced did not verify and was discarded"
            case .processNotProtected(let s): return "this process's memory is not protected from debuggers: \(s)"
            }
        }
    }

    /// Everything needed to use a key again. Contains nothing secret: an
    /// enclave key handle that only this device's enclave can use, the public
    /// key, and public data about the top tree. Safe to store as a plain file.
    public struct StoredKey: Codable, Sendable {
        public var format: String
        public var parameterSetName: String
        public var enclaveKeyType: String
        public var enclaveKeyBlob: Data
        public var pkSeed: String
        public var pkRoot: String
        public var topTreeLeaves: Data
        public var topTreeWotsSignatures: Data
        /// Public leaves of every second-layer tree. Present in keys made by
        /// this version; lets signing drop each second-layer seed at once.
        public var secondLayerLeaves: Data?
        /// Whether the enclave key was created to need Touch ID, Face ID or the
        /// device password. Informational: the enclave enforces it regardless.
        public var requiresUserPresence: Bool?

        enum CodingKeys: String, CodingKey {
            case format, enclaveKeyType, enclaveKeyBlob, pkSeed, pkRoot, topTreeLeaves, topTreeWotsSignatures, secondLayerLeaves, requiresUserPresence
            case parameterSetName = "parameterSet"
        }

        public var parameterSet: ParameterSet? { ParameterSet(rawValue: parameterSetName) }
        /// PK.seed || PK.root, as FIPS 205 encodes a public key.
        public var publicKey: Data { Data(hexDecode(pkSeed + pkRoot) ?? []) }
    }

    public struct KeyGenerationReport: Sendable {
        public let enclaveCalls: Int
        /// How long the top-tree seed was in memory, in seconds.
        public let topSeedExposure: TimeInterval
        public let maxSecondLayerSeedsAtOnce: Int
    }

    public struct SignatureReport: Sendable {
        public let enclaveCalls: Int
        /// Longest time any one derived seed was in memory, in seconds.
        public let longestSeedExposure: TimeInterval
        /// Total time some derived seed was in memory, in seconds.
        public let totalSeedExposure: TimeInterval
        /// Time the second-layer seed was in memory, in seconds. Of the
        /// values handled while signing, this one is the most powerful.
        public let secondLayerSeedExposure: TimeInterval
        /// False for keys made before second-layer data was stored.
        public let secondLayerFromStoredData: Bool
    }

    // MARK: Approval

    public static var isAvailable: Bool { SecureEnclave.isAvailable }

    /// Asks the user once (Touch ID, Face ID or the device password) and
    /// returns a context that covers every enclave call made with it and can
    /// never show another prompt. Blocks; do not call on the main thread.
    public static func approvedContext(reason: String) throws -> LAContext {
        let ctx = LAContext()
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else {
            throw Failure.approvalDenied(err?.localizedDescription ?? "this device cannot ask for approval")
        }
        let done = DispatchSemaphore(value: 0)
        var ok = false
        var why: Error?
        ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
            ok = success; why = error; done.signal()
        }
        done.wait()
        guard ok else { throw Failure.approvalDenied(why?.localizedDescription ?? "unknown") }
        ctx.interactionNotAllowed = true
        return ctx
    }

    /// A context that never prompts. Use it for keys created without the
    /// user-presence requirement, or to make sure nothing can prompt.
    public static func silentContext() -> LAContext {
        let ctx = LAContext()
        ctx.interactionNotAllowed = true
        return ctx
    }

    // MARK: Key generation

    /// Creates a new key. `requireUserPresence` (the default) makes the
    /// enclave refuse every use of the key without the user's approval; pass
    /// a context from `approvedContext(reason:)` so one approval covers the
    /// whole operation.
    public static func generateKey(_ parameterSet: ParameterSet = .sha2_128s, requireUserPresence: Bool = true,
                                   authenticationContext: LAContext? = nil) throws -> (key: StoredKey, report: KeyGenerationReport) {
        guard SecureEnclave.isAvailable else { throw Failure.enclaveUnavailable }
        let p = parameterSet.core
        let arena = try SecureArena()
        let key: SecureEnclave.MLKEM768.PrivateKey
        if requireUserPresence {
            guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil) else {
                throw Failure.invalidStoredKey("cannot build the access rule")
            }
            key = try SecureEnclave.MLKEM768.PrivateKey(accessControl: ac, authenticationContext: authenticationContext)
        } else {
            key = try SecureEnclave.MLKEM768.PrivateKey()
        }
        var pkSeed = [UInt8](repeating: 0, count: p.n)  // public value
        guard SecRandomCopyBytes(kSecRandomDefault, p.n, &pkSeed) == errSecSuccess else {
            throw Failure.invalidStoredKey("no randomness available")
        }
        let hc = HashCtx(p, pkSeed: pkSeed)
        let source = OracleSecretSource(oracle: EnclaveOracle(key: key), p: p, pkSeed: pkSeed, allowTopLayer: true)
        let (root, cache, report) = try slhKeygen(hc, source: source, arena: arena)
        let stored = StoredKey(format: "se-slh-dsa/v1", parameterSetName: p.name, enclaveKeyType: "SecureEnclave.MLKEM768",
                               enclaveKeyBlob: key.dataRepresentation, pkSeed: hexEncode(pkSeed), pkRoot: hexEncode(root),
                               topTreeLeaves: Data(cache.leaves), topTreeWotsSignatures: Data(cache.wotsSignatures),
                               secondLayerLeaves: Data(cache.secondLayerLeaves),
                               requiresUserPresence: requireUserPresence)
        return (stored, KeyGenerationReport(enclaveCalls: source.calls,
                                            topSeedExposure: Double(report.topSeedExposureNanos) / 1e9,
                                            maxSecondLayerSeedsAtOnce: report.maxSecondLayerSeedsAtOnce))
    }

    // MARK: Signing

    /// Signs with a stored key. Holds one block of protected memory for its
    /// lifetime; it is inaccessible and zeroed except while `sign` is running.
    /// Not safe to use from several threads at once.
    public final class Signer {
        public let parameterSet: ParameterSet
        public let publicKey: Data
        public private(set) var lastReport: SignatureReport?

        private let hc: HashCtx
        private let pkRoot: [UInt8]
        private let cache: TopTreeCache
        private let source: OracleSecretSource
        private let arena: SecureArena

        public init(key: StoredKey, authenticationContext: LAContext? = nil) throws {
            guard SecureEnclave.isAvailable else { throw Failure.enclaveUnavailable }
            guard key.format == "se-slh-dsa/v1", let ps = key.parameterSet else { throw Failure.invalidStoredKey("unknown format or parameter set") }
            let p = ps.core
            guard let seed = hexDecode(key.pkSeed), let root = hexDecode(key.pkRoot), seed.count == p.n, root.count == p.n else {
                throw Failure.invalidStoredKey("bad public key")
            }
            let cache = TopTreeCache(leaves: [UInt8](key.topTreeLeaves), wotsSignatures: [UInt8](key.topTreeWotsSignatures),
                                     secondLayerLeaves: [UInt8](key.secondLayerLeaves ?? Data()))
            guard cache.leaves.count == (1 << p.hp) * p.n, cache.wotsSignatures.count == (1 << p.hp) * p.len * p.n else {
                throw Failure.invalidStoredKey("bad top-tree data")
            }
            guard cache.secondLayerLeaves.isEmpty || cache.secondLayerLeaves.count == (1 << (2 * p.hp)) * p.n else {
                throw Failure.invalidStoredKey("bad second-layer data")
            }
            let enclaveKey = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: key.enclaveKeyBlob, authenticationContext: authenticationContext)
            parameterSet = ps
            publicKey = Data(seed + root)
            hc = HashCtx(p, pkSeed: seed)
            pkRoot = root
            self.cache = cache
            // allowTopLayer: false -- signing can never ask for the top-tree seed.
            source = OracleSecretSource(oracle: EnclaveOracle(key: enclaveKey), p: p, pkSeed: seed, allowTopLayer: false)
            arena = try SecureArena()
        }

        /// Total enclave calls made by this signer.
        public var enclaveCalls: Int { source.calls }

        /// Returns a FIPS 205 signature. `hedged` mixes fresh randomness into
        /// the signature; otherwise signing is deterministic. The signature is
        /// verified before it is returned.
        public func sign(_ message: Data, context: Data = Data(), hedged: Bool = false) throws -> Data {
            let p = hc.p
            var optRand: [UInt8]? = nil
            if hedged {
                var r = [UInt8](repeating: 0, count: p.n)
                guard SecRandomCopyBytes(kSecRandomDefault, p.n, &r) == errSecSuccess else { throw Failure.invalidStoredKey("no randomness available") }
                optRand = r
            }
            let before = source.calls
            let msg = [UInt8](message), ctx = [UInt8](context)
            let (sig, report) = try slhSign(hc, pkRoot: pkRoot, source: source, top: cache, arena: arena, message: msg, context: ctx, optRand: optRand)
            guard slhVerify(p, publicKey: [UInt8](publicKey), message: msg, context: ctx, signature: sig) else { throw Failure.selfCheckFailed }
            lastReport = SignatureReport(enclaveCalls: source.calls - before,
                                         longestSeedExposure: Double(report.longestSeedExposureNanos) / 1e9,
                                         totalSeedExposure: Double(report.totalSeedExposureNanos) / 1e9,
                                         secondLayerSeedExposure: Double(report.secondLayerSeedNanos) / 1e9,
                                         secondLayerFromStoredData: report.secondLayerFromStoredData)
            return Data(sig)
        }

        /// For tests: true if the protected memory is all zero right now.
        public func protectedMemoryIsZero() -> Bool { arena.readBackIsZero() }
    }

    // MARK: Verification

    public static func verify(signature: Data, message: Data, context: Data = Data(), publicKey: Data, parameterSet: ParameterSet) -> Bool {
        slhVerify(parameterSet.core, publicKey: [UInt8](publicKey), message: [UInt8](message), context: [UInt8](context), signature: [UInt8](signature))
    }

    // MARK: Process protection

    /// Whether another process could read this process's memory with a
    /// debugger. That is decided by how the host app is signed and run, not
    /// by this library; these calls let the host check it and tighten it.
    public enum ProcessHardening {
        public struct Assessment: Sendable {
            /// A debugger is attached right now.
            public let debuggerAttached: Bool
            /// The code signature carries `get-task-allow`, which lets a
            /// debugger attach. nil if it could not be determined (iOS).
            public let allowsDebugger: Bool?
            /// Signed with the hardened runtime. nil if not determined (iOS).
            public let hardenedRuntime: Bool?
            /// `denyDebuggerAttach()` has been applied in this process.
            public let attachDenied: Bool

            /// True if nothing found here would let a debugger read this
            /// process: hardened runtime without `get-task-allow`, or attach
            /// denied. nil where the signature could not be inspected.
            public var protectedFromDebuggers: Bool? {
                if debuggerAttached { return false }
                if attachDenied { return true }
                guard let allows = allowsDebugger, let hardened = hardenedRuntime else { return nil }
                return hardened && !allows
            }
        }

        nonisolated(unsafe) private static var denied = false

        public static func assess() -> Assessment {
            var info = kinfo_proc()
            var size = MemoryLayout<kinfo_proc>.stride
            var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
            let traced = sysctl(&mib, 4, &info, &size, nil, 0) == 0 && (info.kp_proc.p_flag & P_TRACED) != 0
            var allows: Bool? = nil
            var hardened: Bool? = nil
            #if os(macOS)
            var code: SecCode?
            var staticCode: SecStaticCode?
            var dict: CFDictionary?
            if SecCodeCopySelf([], &code) == errSecSuccess, let code,
               SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
               SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &dict) == errSecSuccess,
               let d = dict as? [String: Any] {
                let flags = (d[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
                hardened = (flags & 0x10000) != 0   // kSecCodeSignatureRuntime
                let ents = d[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:]
                allows = (ents["com.apple.security.get-task-allow"] as? Bool) ?? false
            }
            #endif
            return Assessment(debuggerAttached: traced, allowsDebugger: allows, hardenedRuntime: hardened, attachDenied: denied)
        }

        /// Throws unless `assess()` finds this process protected from
        /// debuggers. Call it before creating a `Signer` or a key if secrets
        /// must not be handled in a debuggable process. Where the signature
        /// cannot be inspected (iOS) it only checks for an attached debugger.
        public static func requireProtected() throws {
            let a = assess()
            if a.debuggerAttached { throw Failure.processNotProtected("a debugger is attached") }
            if a.protectedFromDebuggers == false {
                throw Failure.processNotProtected("not signed with the hardened runtime, or signed with get-task-allow, and attach is not denied")
            }
        }

        /// Stops the process writing a core dump, which would contain its memory.
        @discardableResult
        public static func disableCoreDumps() -> Bool {
            var limit = rlimit(rlim_cur: 0, rlim_max: 0)
            return setrlimit(RLIMIT_CORE, &limit) == 0
        }

        /// Refuses debugger attachment for the rest of the process's life.
        /// macOS only; returns false elsewhere.
        @discardableResult
        public static func denyDebuggerAttach() -> Bool {
            #if os(macOS)
            typealias Ptrace = @convention(c) (CInt, pid_t, UnsafeMutableRawPointer?, CInt) -> CInt
            guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "ptrace") else { return false }
            let ok = unsafeBitCast(sym, to: Ptrace.self)(31 /* PT_DENY_ATTACH */, 0, nil, 0) == 0
            if ok { denied = true }
            return ok
            #else
            return false
            #endif
        }
    }
}

/// The enclave key as an oracle. The enclave's 32-byte answer arrives in a
/// CryptoKit `SymmetricKey`; the bytes are copied from there directly into
/// the caller's protected memory, with no intermediate copy made here.
struct EnclaveOracle: RejectionOracle {
    let key: SecureEnclave.MLKEM768.PrivateKey

    func evaluate(_ input: [UInt8], into dst: UnsafeMutableRawPointer, count: Int) throws {
        let answer = try key.decapsulate(Data(input))
        try answer.withUnsafeBytes { raw in
            guard raw.count == 32, count <= 32, let base = raw.baseAddress else {
                throw EnclaveSLHDSA.Failure.invalidStoredKey("unexpected enclave answer")
            }
            dst.copyMemory(from: base, byteCount: count)
        }
    }
}
