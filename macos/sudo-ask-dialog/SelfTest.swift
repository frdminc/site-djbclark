import AppKit
import Foundation

/// Headless deterministic self-tests for SudoAskDialog (invoked via `--self-test`).
func runSelfTests() -> Int32 {
    var passed = 0
    var failed = 0

    func check(_ cond: Bool, _ msg: String) {
        if cond {
            passed += 1
        } else {
            failed += 1
            fputs("FAIL: \(msg)\n", stderr)
        }
    }

    // 1. Top-center placement math on standard MacBook display (dock 57pt bottom, menu bar 29pt top)
    let macbookVis = NSRect(x: 0, y: 57, width: 1496, height: 881)
    let f1 = topCenterFrame(visibleFrame: macbookVis, desiredWidth: 560, desiredHeight: 340)
    check(f1.width == 560, "width matches desired 560, got \(f1.width)")
    check(f1.height == 340, "height matches desired 340, got \(f1.height)")
    check(f1.maxY == macbookVis.maxY, "attached flush under menu bar: maxY \(f1.maxY) == \(macbookVis.maxY)")
    check(abs(f1.midX - macbookVis.midX) <= 1.0, "horizontally centered: midX \(f1.midX) vs \(macbookVis.midX)")
    check(f1.minY > macbookVis.midY, "stays strictly above screen vertical center (clear of Touch ID box): minY \(f1.minY) > midY \(macbookVis.midY)")

    // 2. Oversized desired height is clamped so it stays in the upper half (above Touch ID box)
    let fTall = topCenterFrame(visibleFrame: macbookVis, desiredWidth: 560, desiredHeight: 800)
    check(fTall.maxY == macbookVis.maxY, "clamped tall dialog still flush under menu bar")
    check(fTall.minY >= macbookVis.midY, "clamped tall dialog stays above screen vertical center: minY \(fTall.minY) >= \(macbookVis.midY)")

    // 3. Secondary display with non-zero origin (e.g., monitor to the right at x=1496, y=100)
    let extVis = NSRect(x: 1496, y: 100, width: 2560, height: 1400)
    let fExt = topCenterFrame(visibleFrame: extVis, desiredWidth: 560, desiredHeight: 320)
    check(fExt.maxY == extVis.maxY, "external display flush under menu bar: \(fExt.maxY) == \(extVis.maxY)")
    check(abs(fExt.midX - extVis.midX) <= 1.0, "external display centered: \(fExt.midX) == \(extVis.midX)")

    // 4. Slim Touch ID strip frame stays anchored flush to visibleFrame.maxY
    let sFrame = stripFrame(visibleFrame: macbookVis, desiredWidth: 500, height: 46)
    check(sFrame.maxY == macbookVis.maxY, "strip attached flush under menu bar: \(sFrame.maxY) == \(macbookVis.maxY)")
    check(sFrame.height == 46, "strip height is 46")
    check(abs(sFrame.midX - macbookVis.midX) <= 1.0, "strip horizontally centered")
    check(sFrame.minY - macbookVis.midY > 350, "strip sits far above Touch ID box center")

    // 5. Keyboard safety: Return, KP-Enter, Escape, Space, Cmd+Q, Cmd+W, Cmd+H swallowed; Cmd+C/A allowed
    check(swallowsKey(36), "swallows Return (36)")
    check(swallowsKey(76), "swallows Keypad Enter (76)")
    check(swallowsKey(53), "swallows Escape (53)")
    check(swallowsKey(49), "swallows Space (49)")
    check(swallowsKey(12, modifiers: .command), "swallows Cmd+Q")
    check(swallowsKey(13, modifiers: .command), "swallows Cmd+W")
    check(swallowsKey(4, modifiers: .command), "swallows Cmd+H")
    check(!swallowsKey(8, modifiers: .command), "allows Cmd+C")
    check(!swallowsKey(0, modifiers: .command), "allows Cmd+A")

    // 6. BiDi & control-char sanitization
    let hostile = "safe\u{202E}txt\nline2\u{0007}\u{200B}ok"
    let clean = sanitizeDisplayText(hostile)
    check(!clean.contains("\u{202E}"), "strips RLO BiDi override")
    check(!clean.contains("\u{200B}"), "strips zero-width space")
    check(!clean.contains("\n"), "strips newline")
    check(!clean.contains("\u{0007}"), "strips BEL")
    check(clean.contains("safe") && clean.contains("ok"), "preserves safe characters")

    // 7. Click grace blocks premature clicks and opens after graceDuration
    var g = ClickGrace(graceDuration: 0.30)
    g.arm(now: 100.0)
    check(!g.isReady(now: 100.0), "not ready at t=0")
    check(!g.isReady(now: 100.29), "not ready at t=0.29")
    check(g.isReady(now: 100.30), "ready at t=0.30")
    check(g.isReady(now: 101.0), "ready at t=1.0")

    // 8. Queue waiter counting & dead-PID pruning
    let tmpDir = NSTemporaryDirectory() + "sudo-ask-selftest-\(getpid())-\(UUID().uuidString.prefix(6))"
    let fm = FileManager.default
    try? fm.createDirectory(atPath: tmpDir, withIntermediateDirectories: true)
    defer { try? fm.removeItem(atPath: tmpDir) }

    // Write 1 dead PID waiter (99999999) + 1 live PID waiter (parent PID = getppid()) + own PID
    let deadFile = (tmpDir as NSString).appendingPathComponent("waiter.99999999.dead")
    let liveFile = (tmpDir as NSString).appendingPathComponent("waiter.\(getppid()).live")
    let ownFile = (tmpDir as NSString).appendingPathComponent("waiter.\(getpid()).self")
    try? "99999999\n".write(toFile: deadFile, atomically: true, encoding: .utf8)
    try? "\(getppid())\n".write(toFile: liveFile, atomically: true, encoding: .utf8)
    try? "\(getpid())\n".write(toFile: ownFile, atomically: true, encoding: .utf8)

    let count = QueueCoordinator.countLiveWaiters(in: tmpDir, excludingPid: getpid())
    check(count == 1, "counts exactly 1 live other waiter (got \(count))")
    check(!fm.fileExists(atPath: deadFile), "pruned stale dead-PID waiter file")

    // 9. Queue lock acquire/release works
    let q = QueueCoordinator(queueDir: tmpDir)
    check(q.acquire(timeoutSeconds: 2.0), "queue acquire succeeds")
    q.release()

    // 10. JSON round-trip decoding of demo payloads (including Jev caution & routine)
    for kind in ["approval", "root", "grant", "critical", "caution"] {
        let p = demoPayload(kind: kind)
        if let data = try? JSONEncoder().encode(p),
           let dec = try? JSONDecoder().decode(DialogPayload.self, from: data) {
            check(dec == p, "JSON round-trip matches for \(kind)")
        } else {
            check(false, "JSON encode/decode failed for \(kind)")
        }
    }
    let cautionDemo = demoPayload(kind: "caution")
    check(cautionDemo.jev_initial?.verdict == "caution", "caution demo carries Jev caution verdict")
    check(!(cautionDemo.jev_initial?.banner.isEmpty ?? true), "caution demo carries caution banner text")

    // 11. Countdown formatting
    check(formatCountdown(600) == "10:00", "600s -> 10:00")
    check(formatCountdown(65) == "1:05", "65s -> 1:05")
    check(formatCountdown(0) == "0:00", "0s -> 0:00")
    check(formatCountdown(-5) == "0:00", "-5s -> 0:00")

    print("sudo-ask-dialog self-test: \(passed) passed, \(failed) failed")
    return failed == 0 ? 0 : 1
}
