import AppKit
import CoreGraphics
import Darwin
import Foundation

private func handlePreAppSignal(_ sig: Int32) {
    gStopAcquiring = 1
}

private func hasGuiSession() -> Bool {
    guard CGSessionCopyCurrentDictionary() != nil else { return false }
    return !NSScreen.screens.isEmpty
}

private func parseArgs() -> (
    selfTest: Bool,
    demo: Bool,
    demoStrip: Bool,
    demoKind: String,
    payloadPath: String?,
    decisionFile: String?,
    parentPid: pid_t,
    waitSignalOnly: Bool
) {
    var selfTest = false
    var demo = false
    var demoStrip = false
    var demoKind = "approval"
    var payloadPath: String?
    var decisionFile: String?
    var parentPid: pid_t = getppid()
    var waitSignalOnly = false

    var i = 1
    let args = CommandLine.arguments
    while i < args.count {
        switch args[i] {
        case "--self-test":
            selfTest = true
            i += 1
        case "--demo":
            demo = true
            if i + 1 < args.count && !args[i + 1].hasPrefix("-") {
                demoKind = args[i + 1]
                i += 2
            } else {
                i += 1
            }
        case "--demo-strip":
            demo = true
            demoStrip = true
            if i + 1 < args.count && !args[i + 1].hasPrefix("-") {
                demoKind = args[i + 1]
                i += 2
            } else {
                i += 1
            }
        case "--payload":
            if i + 1 < args.count { payloadPath = args[i + 1]; i += 2 } else { i += 1 }
        case "--decision-file":
            if i + 1 < args.count { decisionFile = args[i + 1]; i += 2 } else { i += 1 }
        case "--parent-pid":
            if i + 1 < args.count, let p = Int32(args[i + 1]) { parentPid = p; i += 2 } else { i += 1 }
        case "--wait-signal-only":
            waitSignalOnly = true
            i += 1
        default:
            i += 1
        }
    }
    return (selfTest, demo, demoStrip, demoKind, payloadPath, decisionFile, parentPid, waitSignalOnly)
}

let opts = parseArgs()

if opts.selfTest {
    exit(runSelfTests())
}

// Load payload
let payload: DialogPayload
if opts.demo {
    payload = demoPayload(kind: opts.demoKind)
} else if let path = opts.payloadPath {
    do {
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        payload = try JSONDecoder().decode(DialogPayload.self, from: data)
    } catch {
        fputs("sudo-ask-dialog: invalid payload: \(error)\n", stderr)
        writeAtomicDecision(opts.decisionFile, "NO_GUI")
        exit(1)
    }
} else {
    fputs("usage: sudo-ask-dialog --payload FILE [--decision-file FILE] [--parent-pid PID] [--wait-signal-only] | --self-test | --demo [approval|root|grant|critical]\n", stderr)
    exit(64)
}

// Verify GUI session before waiting in queue or opening AppKit
if !hasGuiSession() {
    fputs("sudo-ask-dialog: no active GUI session\n", stderr)
    writeAtomicDecision(opts.decisionFile, "NO_GUI")
    exit(1)
}

// Acquire queue lock (one dialog + Touch ID prompt at a time) before showing the window.
var queue: QueueCoordinator? = nil
if !opts.demo && !payload.queue_dir.isEmpty {
    signal(SIGTERM, handlePreAppSignal)
    signal(SIGINT, handlePreAppSignal)
    let q = QueueCoordinator(queueDir: payload.queue_dir)
    if !q.acquire(timeoutSeconds: TimeInterval(max(1, payload.timeout_s))) {
        if gStopAcquiring == 0 {
            writeAtomicDecision(opts.decisionFile, "TIMEOUT")
        }
        exit(0)
    }
    queue = q
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let controller = SudoAskDialogController(
    payload: payload,
    decisionFile: opts.decisionFile,
    parentPid: opts.parentPid,
    waitSignalOnly: opts.waitSignalOnly,
    demoMode: opts.demo,
    demoStartInStrip: opts.demoStrip,
    queue: queue
)
app.delegate = controller
app.run()
