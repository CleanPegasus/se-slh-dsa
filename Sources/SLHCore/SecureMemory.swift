// The only place this library keeps secret bytes.
//
// One private mapping with an inaccessible guard page on each side. The data
// pages are locked into RAM (never written to swap), not inherited by child
// processes, readable only between open() and close(), and zeroed on close.
//
// What this does: keeps the library's own copies of secrets out of swap, out
// of ordinary heap and stack memory, and away from stray reads inside the
// process. What it does not do: stop a process that is allowed to debug this
// one. That is decided by how the host app is signed, not by this code.

import CommonCrypto
import Darwin
import Foundation

public final class SecureArena {
    /// One worker's private area. Offsets inside a 256-byte lane:
    /// seed 0..32, work 32..64, digest 64..96, address 96..128, SHA-256 state 128..232.
    struct Lane {
        let seed: UnsafeMutableRawPointer
        let work: UnsafeMutableRawPointer
        let digest: UnsafeMutablePointer<UInt8>
        let adrs: UnsafeMutablePointer<UInt8>
        let ctx: UnsafeMutablePointer<CC_SHA256_CTX>
    }

    static let laneSize = 256
    /// Room after the lanes for the start values of one WOTS+ key pair
    /// (at most 67 chains of 32 bytes).
    static let scratchSize = 68 * 32

    private let mapping: UnsafeMutableRawPointer
    private let mappingSize: Int
    private let data: UnsafeMutableRawPointer
    private let dataSize: Int
    public let laneCount: Int
    public private(set) var isOpen = false

    /// `lanes` is the number of threads that may work at once.
    public init(lanes: Int = max(1, min(ProcessInfo.processInfo.activeProcessorCount, 32))) throws {
        precondition(lanes >= 1 && MemoryLayout<CC_SHA256_CTX>.size <= 128)
        let page = Int(getpagesize())
        laneCount = lanes
        dataSize = ((lanes * SecureArena.laneSize + SecureArena.scratchSize + page - 1) / page) * page
        mappingSize = dataSize + 2 * page
        guard let m = mmap(nil, mappingSize, PROT_NONE, MAP_ANON | MAP_PRIVATE, -1, 0), m != MAP_FAILED else {
            throw SLHError.memory("mmap failed (errno \(errno))")
        }
        mapping = m
        data = m + page
        // The pages before and after `data` stay PROT_NONE for good.
        var failure: String?
        if mprotect(data, dataSize, PROT_READ | PROT_WRITE) != 0 { failure = "mprotect failed (errno \(errno))" }
        if failure == nil, mlock(data, dataSize) != 0 { failure = "mlock failed (errno \(errno))" }
        if failure == nil, minherit(data, dataSize, Int32(VM_INHERIT_NONE)) != 0 { failure = "minherit failed (errno \(errno))" }
        if failure == nil {
            memset_s(data, dataSize, 0, dataSize)
            if mprotect(data, dataSize, PROT_NONE) != 0 { failure = "mprotect failed (errno \(errno))" }
        }
        if let failure {
            munmap(mapping, mappingSize)
            throw SLHError.memory(failure)
        }
    }

    deinit {
        if mprotect(data, dataSize, PROT_READ | PROT_WRITE) == 0 { memset_s(data, dataSize, 0, dataSize) }
        munlock(data, dataSize)
        munmap(mapping, mappingSize)
    }

    func lane(_ i: Int) -> Lane {
        precondition(i >= 0 && i < laneCount)
        let b = data + i * SecureArena.laneSize
        return Lane(seed: b, work: b + 32, digest: (b + 64).assumingMemoryBound(to: UInt8.self),
                    adrs: (b + 96).assumingMemoryBound(to: UInt8.self),
                    ctx: (b + 128).assumingMemoryBound(to: CC_SHA256_CTX.self))
    }

    /// The scratch area after the lanes. Single-threaded use only.
    var scratch: UnsafeMutableRawPointer { data + laneCount * SecureArena.laneSize }

    /// Zero the seed slot of lane 0, leaving everything else in place.
    func wipeSeed() {
        memset_s(data, 32, 0, 32)
    }

    /// Zero everything. Only valid while open, and only when no worker is running.
    func wipe() {
        memset_s(data, dataSize, 0, dataSize)
    }

    /// Runs `body` with the region accessible. Whatever happens in `body`,
    /// including a thrown error, the region is zeroed and made inaccessible
    /// again before this returns.
    func withOpen<T>(_ body: () throws -> T) throws -> T {
        precondition(!isOpen, "SecureArena is not reentrant")
        guard mprotect(data, dataSize, PROT_READ | PROT_WRITE) == 0 else {
            throw SLHError.memory("mprotect failed (errno \(errno))")
        }
        isOpen = true
        defer {
            memset_s(data, dataSize, 0, dataSize)
            isOpen = false
            if mprotect(data, dataSize, PROT_NONE) != 0 { fatalError("cannot re-protect secret memory") }
        }
        return try body()
    }

    /// For tests: is every byte of the region zero right now?
    public func readBackIsZero() -> Bool {
        precondition(!isOpen)
        guard mprotect(data, dataSize, PROT_READ) == 0 else { return false }
        defer { if mprotect(data, dataSize, PROT_NONE) != 0 { fatalError("cannot re-protect secret memory") } }
        let p = data.assumingMemoryBound(to: UInt8.self)
        var acc: UInt8 = 0
        for i in 0..<dataSize { acc |= p[i] }
        return acc == 0
    }

    /// For tests only: holds `bytes` in the seed slot with the region open
    /// while `body` runs, and reports the address they are at.
    public func holdForTest(_ bytes: [UInt8], _ body: (UInt) -> Void) throws {
        try withOpen {
            lane(0).seed.copyMemory(from: bytes, byteCount: min(bytes.count, 32))
            body(UInt(bitPattern: lane(0).seed))
        }
    }
}
