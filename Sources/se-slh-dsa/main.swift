// se-slh-dsa: command-line signer built on the EnclaveSLHDSA library.
// It has no software fallback: without the enclave it cannot create or use a key.

import EnclaveSLHDSA
import Foundation
import LocalAuthentication

func fail(_ s: String) -> Never {
    FileHandle.standardError.write(Data(("error: " + s + "\n").utf8))
    exit(1)
}

func note(_ s: String) {
    FileHandle.standardError.write(Data((s + "\n").utf8))
}

let usage = """
usage:
  se-slh-dsa keygen --key <file> [--params SLH-DSA-SHA2-128s] [--no-touch-id]
  se-slh-dsa pubkey --key <file>
  se-slh-dsa protection        (report whether a debugger could read this process)
  se-slh-dsa sign   --key <file> --in <message file> --out <signature file> [--hedged] [--context <hex>]
  se-slh-dsa sign-batch --key <file> --out-dir <dir> [--hedged] [--context <hex>] -- <message file>...
  se-slh-dsa verify (--key <file> | --params <set> --pub <hex>) --in <message file> --sig <signature file> [--context <hex>]
By default a new key needs Touch ID or the login password for every use; one
approval covers everything a single command does.
--no-touch-id  create a key that needs no approval (any program holding the
               key file can then use it)
--no-prompt  never show an approval prompt (fails if one would be needed)
parameter sets: \(EnclaveSLHDSA.ParameterSet.allCases.map(\.rawValue).joined(separator: ", "))
"""

// This process handles key material: no core dumps, no debugger. If the
// debugger cannot be shut out, it refuses to run.
EnclaveSLHDSA.ProcessHardening.disableCoreDumps()
let assessmentAtStart = EnclaveSLHDSA.ProcessHardening.assess()
// SE_SLH_DSA_NO_DENY_ATTACH=1 skips the deny-attach call, for testing the
// check below. It cannot weaken the tool: without deny-attach, the check
// passes only if the binary is signed so that debuggers are shut out anyway.
if ProcessInfo.processInfo.environment["SE_SLH_DSA_NO_DENY_ATTACH"] != "1" {
    EnclaveSLHDSA.ProcessHardening.denyDebuggerAttach()
}
do { try EnclaveSLHDSA.ProcessHardening.requireProtected() } catch { fail("\(error)") }

var args = Array(CommandLine.arguments.dropFirst())
guard !args.isEmpty else { fail(usage) }
let command = args.removeFirst()
var opts = [String: String]()
var flags = Set<String>()
var positional = [String]()
do {
    let known: Set<String> = ["--hedged", "--touch-id", "--no-touch-id", "--no-prompt"]
    var i = 0
    while i < args.count {
        let a = args[i]
        if a == "--" { positional = Array(args[(i + 1)...]); break }
        guard a.hasPrefix("--") else { fail("unexpected argument \(a)\n" + usage) }
        if known.contains(a) { flags.insert(a); i += 1; continue }
        guard i + 1 < args.count else { fail("\(a) needs a value") }
        opts[a] = args[i + 1]
        i += 2
    }
}

func need(_ k: String) -> String {
    guard let v = opts[k] else { fail("missing \(k)\n" + usage) }
    return v
}

func readFile(_ path: String) -> Data {
    guard let d = FileManager.default.contents(atPath: path) else { fail("cannot read \(path)") }
    return d
}

func hexData(_ s: String) -> Data? {
    let u = Array(s.utf8)
    guard u.count % 2 == 0 else { return nil }
    var out = Data(capacity: u.count / 2)
    var i = 0
    while i < u.count {
        guard let b = UInt8(String(decoding: u[i..<(i + 2)], as: UTF8.self), radix: 16) else { return nil }
        out.append(b)
        i += 2
    }
    return out
}

func hexString(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

func loadKey(_ path: String) -> EnclaveSLHDSA.StoredKey {
    guard let d = FileManager.default.contents(atPath: path) else { fail("cannot read key file \(path)") }
    guard let k = try? JSONDecoder().decode(EnclaveSLHDSA.StoredKey.self, from: d), k.parameterSet != nil else {
        fail("\(path) is not a se-slh-dsa key file")
    }
    return k
}

func contextData() -> Data {
    guard let c = opts["--context"] else { return Data() }
    guard let b = hexData(c), b.count <= 255 else { fail("--context must be hex, at most 255 bytes") }
    return b
}

func now() -> UInt64 { DispatchTime.now().uptimeNanoseconds }
func elapsedMs(since t: UInt64) -> Double { Double(now() - t) / 1e6 }

var approvalsRequested = 0

/// One approval at most, then no further prompt is possible.
func authContext(needsApproval: Bool, reason: String) throws -> LAContext {
    if flags.contains("--no-prompt") || !needsApproval { return EnclaveSLHDSA.silentContext() }
    approvalsRequested += 1
    return try EnclaveSLHDSA.approvedContext(reason: reason)
}

func openSigner(_ path: String, reason: (String) -> String) throws -> EnclaveSLHDSA.Signer {
    let key = loadKey(path)
    let ctx = try authContext(needsApproval: key.requiresUserPresence ?? false, reason: reason(key.parameterSetName))
    return try EnclaveSLHDSA.Signer(key: key, authenticationContext: ctx)
}

do {
    switch command {
    case "keygen":
        let path = need("--key")
        guard !FileManager.default.fileExists(atPath: path) else { fail("\(path) already exists; refusing to overwrite a key") }
        guard let ps = EnclaveSLHDSA.ParameterSet(rawValue: opts["--params"] ?? "SLH-DSA-SHA2-128s") else { fail("unknown parameter set") }
        let gated = !flags.contains("--no-touch-id")
        let ctx = try authContext(needsApproval: gated, reason: "create a \(ps.rawValue) signing key")
        let t0 = now()
        let (key, report) = try EnclaveSLHDSA.generateKey(ps, requireUserPresence: gated, authenticationContext: ctx)
        let took = elapsedMs(since: t0)
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard FileManager.default.createFile(atPath: path, contents: try enc.encode(key), attributes: [.posixPermissions: 0o600]) else {
            fail("cannot write \(path)")
        }
        note(String(format: "%@ key created in %.0f ms, %d enclave calls, %d approval prompt(s); top-tree seed in memory for %.2f ms",
                    ps.rawValue, took, report.enclaveCalls, approvalsRequested, report.topSeedExposure * 1000))
        print(hexString(key.publicKey))

    case "protection":
        let now = EnclaveSLHDSA.ProcessHardening.assess()
        func show(_ b: Bool?) -> String { b.map { $0 ? "yes" : "no" } ?? "unknown" }
        print("hardened runtime: \(show(assessmentAtStart.hardenedRuntime)); signed to allow debuggers: \(show(assessmentAtStart.allowsDebugger)); "
              + "debugger attached: \(show(now.debuggerAttached)); attach denied: \(show(now.attachDenied)); protected from debuggers: \(show(now.protectedFromDebuggers))")

    case "pubkey":
        print(hexString(loadKey(need("--key")).publicKey))

    case "sign":
        let msg = readFile(need("--in"))
        let out = need("--out")
        let t0 = now()
        let signer = try openSigner(need("--key")) { "sign one message with a \($0) key" }
        let sig = try signer.sign(msg, context: contextData(), hedged: flags.contains("--hedged"))
        guard FileManager.default.createFile(atPath: out, contents: sig) else { fail("cannot write \(out)") }
        let r = signer.lastReport!
        note(String(format: "%@ signature, %d bytes, %.0f ms, %d enclave calls; a derived seed was in memory for %.2f ms in total, %.2f ms at most at a time; second-layer seed %.4f ms%@",
                    signer.parameterSet.rawValue, sig.count, elapsedMs(since: t0), r.enclaveCalls, r.totalSeedExposure * 1000, r.longestSeedExposure * 1000,
                    r.secondLayerSeedExposure * 1000, r.secondLayerFromStoredData ? "" : " (old key: no stored second-layer data)"))

    case "sign-batch":
        guard !positional.isEmpty else { fail("no message files given after --\n" + usage) }
        let outDir = need("--out-dir")
        try FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)
        let messages = positional.map { ($0, readFile($0)) }
        let t0 = now()
        let signer = try openSigner(need("--key")) { "sign \(messages.count) messages with a \($0) key" }
        let tApproved = now()
        for (path, msg) in messages {
            let t = now()
            let sig = try signer.sign(msg, context: contextData(), hedged: flags.contains("--hedged"))
            let out = outDir + "/" + (path as NSString).lastPathComponent + ".sig"
            guard FileManager.default.createFile(atPath: out, contents: sig) else { fail("cannot write \(out)") }
            note(String(format: "  %@ -> %@  %.0f ms, %d enclave calls", path, out, elapsedMs(since: t), signer.lastReport!.enclaveCalls))
        }
        note(String(format: "%@: %d signatures, %d enclave calls, %d approval prompt(s); %.0f ms signing after %.0f ms waiting for approval",
                    signer.parameterSet.rawValue, messages.count, signer.enclaveCalls, approvalsRequested, elapsedMs(since: tApproved), Double(tApproved - t0) / 1e6))

    case "verify":
        let ps: EnclaveSLHDSA.ParameterSet
        let pk: Data
        if let k = opts["--key"] {
            let key = loadKey(k)
            ps = key.parameterSet!
            pk = key.publicKey
        } else {
            guard let p = EnclaveSLHDSA.ParameterSet(rawValue: need("--params")), let b = hexData(need("--pub")) else { fail("bad --params or --pub") }
            ps = p
            pk = b
        }
        let ok = EnclaveSLHDSA.verify(signature: readFile(need("--sig")), message: readFile(need("--in")), context: contextData(), publicKey: pk, parameterSet: ps)
        print(ok ? "valid" : "INVALID")
        exit(ok ? 0 : 1)

    default:
        fail(usage)
    }
} catch {
    fail("\(error)")
}
