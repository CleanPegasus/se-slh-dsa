// A small test app: does SLH-DSA signing with an enclave-held root secret
// work on this iPhone? Results go to the screen, to stdout, and to
// Documents/run/ (log.txt plus public keys, messages and signatures).
//
// Launch arguments: -autorun (tests that need no approval), -autorun-gated
// (the Face ID / passcode test).

import SwiftUI
import UIKit

@MainActor
final class Runner: ObservableObject {
    @Published var lines: [String] = []
    @Published var busy = false
    private var logFile: URL?

    private nonisolated func emit(_ s: String) {
        print(s)
        fflush(stdout)
        Task { @MainActor in
            self.lines.append(s)
            if let f = self.logFile {
                try? (self.lines.joined(separator: "\n") + "\n").write(to: f, atomically: true, encoding: .utf8)
            }
        }
    }

    /// Runs `body` off the main thread; `reset` starts a fresh Documents/run/.
    func run(reset: Bool, _ body: @escaping (EnclaveTests) -> Void) {
        guard !busy else { return }
        busy = true
        let tests = EnclaveTests(log: { [weak self] s in self?.emit(s) })
        if reset { lines = []; tests.resetOutput() }
        logFile = tests.runDir.appendingPathComponent("log.txt")
        let device = "\(UIDevice.current.model), \(UIDevice.current.systemName) \(UIDevice.current.systemVersion)"
        #if targetEnvironment(simulator)
        let where_ = "SIMULATOR (not an iPhone's enclave)"
        #else
        let where_ = "physical device"
        #endif
        #if DEBUG
        let build = "debug build (timings not meaningful)"
        #else
        let build = "release build"
        #endif
        DispatchQueue.global(qos: .userInitiated).async {
            self.emit("-- \(device), \(where_), \(build)")
            body(tests)
            self.emit("-- done")
            DispatchQueue.main.async { self.busy = false }
        }
    }

    func runPlain() {
        run(reset: true) { t in
            t.enclaveCheck()
            t.plainSigning(.sha2_128f)
            t.plainSigning(.sha2_128s)
        }
    }

    func runGated() {
        run(reset: false) { t in t.gatedBatch(.sha2_128s) }
    }
}

struct ContentView: View {
    @StateObject private var runner = Runner()

    var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                HStack(spacing: 12) {
                    Button("Run tests") { runner.runPlain() }
                        .buttonStyle(.borderedProminent)
                    Button("Face ID batch") { runner.runGated() }
                        .buttonStyle(.bordered)
                    if runner.busy { ProgressView() }
                }
                .disabled(runner.busy)
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 4) {
                            ForEach(Array(runner.lines.enumerated()), id: \.offset) { i, line in
                                Text(line)
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(line.contains("FAILED") || line.contains("WRONG") || line.contains("false") ? Color.red : Color.primary)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .id(i)
                            }
                        }
                        .padding(.horizontal)
                    }
                    .onChange(of: runner.lines.count) { _, n in
                        if n > 0 { proxy.scrollTo(n - 1, anchor: .bottom) }
                    }
                }
            }
            .padding(.top, 8)
            .navigationTitle("Enclave SLH-DSA")
            .navigationBarTitleDisplayMode(.inline)
        }
        .onAppear {
            let args = ProcessInfo.processInfo.arguments
            if args.contains("-autorun") { runner.runPlain() } else if args.contains("-autorun-gated") { runner.runGated() }
        }
    }
}

@main
struct EnclaveTestApp: App {
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}
