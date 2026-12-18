import AppKit
import CoreGraphics
import Darwin
import Foundation

// MARK: - Payload schema

struct DetailRow: Codable, Equatable {
    let label: String
    let value: String
    let tooltip: String?

    init(label: String, value: String, tooltip: String? = nil) {
        self.label = label
        self.value = value
        self.tooltip = tooltip
    }
}

struct JevAdvisory: Codable, Equatable {
    let verdict: String
    let pill: String
    let banner: String
    let flags: [String]

    init(verdict: String, pill: String, banner: String = "", flags: [String] = []) {
        self.verdict = verdict
        self.pill = pill
        self.banner = banner
        self.flags = flags
    }
}

struct DialogPayload: Codable, Equatable {
    let category: String
    let badge: String
    let accent: String
    let title: String
    let explanation: String
    let warning: String
    let details: [DetailRow]
    let command: String
    let command_truncated: Bool
    let strip_summary: String
    let timeout_s: Int
    let queue_dir: String
    let jev_result_file: String?
    let jev_initial: JevAdvisory?

    init(
        category: String,
        badge: String,
        accent: String,
        title: String,
        explanation: String,
        warning: String,
        details: [DetailRow],
        command: String,
        command_truncated: Bool,
        strip_summary: String,
        timeout_s: Int,
        queue_dir: String,
        jev_result_file: String? = nil,
        jev_initial: JevAdvisory? = nil
    ) {
        self.category = category
        self.badge = badge
        self.accent = accent
        self.title = title
        self.explanation = explanation
        self.warning = warning
        self.details = details
        self.command = command
        self.command_truncated = command_truncated
        self.strip_summary = strip_summary
        self.timeout_s = timeout_s
        self.queue_dir = queue_dir
        self.jev_result_file = jev_result_file
        self.jev_initial = jev_initial
    }
}

// MARK: - Sanitization & Keyboard safety

/// Strip control characters and Unicode BiDi override/isolate code points from display text.
func sanitizeDisplayText(_ raw: String) -> String {
    var scalars = String.UnicodeScalarView()
    scalars.reserveCapacity(raw.unicodeScalars.count)
    for u in raw.unicodeScalars {
        let v = u.value
        if v < 0x20 || (v >= 0x7F && v <= 0x9F) {
            scalars.append(" ")
            continue
        }
        if (v >= 0x200B && v <= 0x200F) ||
            (v >= 0x202A && v <= 0x202E) ||
            (v >= 0x2066 && v <= 0x2069) ||
            v == 0xFEFF {
            continue
        }
        scalars.append(u)
    }
    return String(scalars)
}

/// Key codes that must NEVER trigger Allow, Deny, or dismiss the dialog.
/// 36 = Return, 76 = Keypad Enter, 53 = Escape, 49 = Space.
func swallowsKey(_ keyCode: UInt16, modifiers: NSEvent.ModifierFlags = []) -> Bool {
    if keyCode == 36 || keyCode == 76 || keyCode == 53 || keyCode == 49 {
        return true
    }
    let cmd = modifiers.intersection(.deviceIndependentFlagsMask).contains(.command)
    if cmd && (keyCode == 12 || keyCode == 13 || keyCode == 4) {
        // Cmd+Q (12), Cmd+W (13), Cmd+H (4)
        return true
    }
    return false
}

// MARK: - Top-center under-menu-bar placement math

/// Compute a frame attached flush under the menu bar (visible.maxY), horizontally centered.
/// Height is clamped to stay in the upper ~48% of the visible screen so it never overlaps
/// macOS's center-screen Touch ID / fingerprint authentication sheet.
func topCenterFrame(
    visibleFrame: NSRect,
    desiredWidth: CGFloat,
    desiredHeight: CGFloat,
    maxHeightFraction: CGFloat = 0.48
) -> NSRect {
    let minW: CGFloat = 320
    let minH: CGFloat = 200
    let maxW = max(minW, visibleFrame.width - 32)
    let width = min(max(desiredWidth, minW), maxW)
    let maxH = max(minH, floor(visibleFrame.height * maxHeightFraction))
    let height = min(max(desiredHeight, minH), maxH)
    let x = round(visibleFrame.midX - width / 2.0)
    let y = round(visibleFrame.maxY - height)
    return NSRect(x: x, y: y, width: width, height: height)
}

/// Compute the slim read-only Touch ID reminder strip frame anchored flush under the menu bar.
func stripFrame(visibleFrame: NSRect, desiredWidth: CGFloat = 480, height: CGFloat = 46) -> NSRect {
    let width = min(max(desiredWidth, 300), max(300, visibleFrame.width - 32))
    let x = round(visibleFrame.midX - width / 2.0)
    let y = round(visibleFrame.maxY - height)
    return NSRect(x: x, y: y, width: width, height: height)
}

/// Pick the screen with the active menu bar / cursor for consistent top-center placement.
func targetScreen() -> NSScreen? {
    let mouse = NSEvent.mouseLocation
    if let underMouse = NSScreen.screens.first(where: { NSMouseInRect(mouse, $0.frame, false) }) {
        return underMouse
    }
    return NSScreen.main ?? NSScreen.screens.first
}

// MARK: - Click grace gate

struct ClickGrace {
    private var armedAt: TimeInterval = 0
    let graceDuration: TimeInterval

    init(graceDuration: TimeInterval = 0.30) {
        self.graceDuration = graceDuration
    }

    mutating func arm(now: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        armedAt = now + graceDuration
    }

    func isReady(now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Bool {
        return now >= armedAt
    }
}

// MARK: - Lockfile queue & "+N more waiting" counter

/// Global flag set by SIGTERM/SIGINT while waiting in QueueCoordinator.acquire().
var gStopAcquiring: sig_atomic_t = 0

/// Atomic write of a single decision word ("ALLOW", "DENY", "TIMEOUT", "NO_GUI") to a regular file (or stdout if nil).
func writeAtomicDecision(_ decisionFile: String?, _ word: String) {
    let line = word + "\n"
    if let path = decisionFile, !path.isEmpty {
        let tmpPath = path + ".tmp.\(getpid())"
        do {
            try line.write(toFile: tmpPath, atomically: false, encoding: .utf8)
            chmod(tmpPath, 0o600)
            if rename(tmpPath, path) != 0 {
                unlink(tmpPath)
            }
        } catch {
            unlink(tmpPath)
        }
    } else {
        fputs(line, stdout)
        fflush(stdout)
    }
}

final class QueueCoordinator {
    let queueDir: String
    private var lockFd: Int32 = -1
    private var ticketPath: String?

    init(queueDir: String) {
        self.queueDir = queueDir
    }

    deinit {
        release()
    }

    /// Register as a waiter and block (polling) until we own dialog.lock or deadline passes.
    /// Returns true if lock acquired, false on timeout or interrupt.
    func acquire(timeoutSeconds: TimeInterval) -> Bool {
        guard !queueDir.isEmpty else { return true }
        let fm = FileManager.default
        do {
            try fm.createDirectory(
                atPath: queueDir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            // If we cannot create queueDir, proceed without serialization rather than hanging.
            return true
        }

        let pid = getpid()
        let nonce = UUID().uuidString.prefix(8)
        let tPath = (queueDir as NSString).appendingPathComponent("waiter.\(pid).\(nonce)")
        try? "\(pid)\n".write(toFile: tPath, atomically: true, encoding: .utf8)
        ticketPath = tPath

        let lockPath = (queueDir as NSString).appendingPathComponent("dialog.lock")
        let fd = open(lockPath, O_CREAT | O_RDWR, 0o600)
        if fd < 0 {
            unlinkTicket()
            return true
        }
        lockFd = fd

        let deadline = Date().addingTimeInterval(max(1.0, timeoutSeconds))
        while true {
            if gStopAcquiring != 0 {
                release()
                return false
            }
            if flock(fd, LOCK_EX | LOCK_NB) == 0 {
                // We now hold the lock: remove our waiter ticket so remaining tickets are strictly others waiting.
                unlinkTicket()
                return true
            }
            if Date() >= deadline {
                release()
                return false
            }
            usleep(120_000) // 120 ms
        }
    }

    func unlinkTicket() {
        if let p = ticketPath {
            unlink(p)
            ticketPath = nil
        }
    }

    func release() {
        unlinkTicket()
        if lockFd >= 0 {
            flock(lockFd, LOCK_UN)
            close(lockFd)
            lockFd = -1
        }
    }

    /// Count live other processes waiting in queueDir; prune stale dead-PID waiter files.
    static func countLiveWaiters(in queueDir: String, excludingPid: pid_t = getpid()) -> Int {
        guard !queueDir.isEmpty else { return 0 }
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(atPath: queueDir) else { return 0 }
        var live = 0
        for name in entries where name.hasPrefix("waiter.") {
            let parts = name.split(separator: ".")
            guard parts.count >= 2, let pidVal = Int32(parts[1]) else { continue }
            if pidVal == excludingPid { continue }
            let fullPath = (queueDir as NSString).appendingPathComponent(name)
            if kill(pidVal, 0) == 0 || errno == EPERM {
                live += 1
            } else if errno == ESRCH {
                unlink(fullPath)
            }
        }
        return live
    }
}

// MARK: - Sudo Touch ID completion watcher (Darwin proc_listchildpids)

@_silgen_name("proc_listchildpids")
private func c_proc_listchildpids(_ ppid: Int32, _ buffer: UnsafeMutableRawPointer?, _ buffersize: Int32) -> Int32

@_silgen_name("proc_pidpath")
private func c_proc_pidpath(_ pid: Int32, _ buffer: UnsafeMutableRawPointer?, _ buffersize: UInt32) -> Int32

func childPids(of ppid: pid_t) -> [pid_t] {
    guard ppid > 1 else { return [] }
    let countBytes = c_proc_listchildpids(ppid, nil, 0)
    guard countBytes > 0 else { return [] }
    let capacity = Int(countBytes) / MemoryLayout<pid_t>.size + 8
    var pids = [pid_t](repeating: 0, count: capacity)
    let actualBytes = pids.withUnsafeMutableBytes { buf in
        c_proc_listchildpids(ppid, buf.baseAddress, Int32(buf.count))
    }
    guard actualBytes > 0 else { return [] }
    let n = min(capacity, Int(actualBytes) / MemoryLayout<pid_t>.size)
    return Array(pids.prefix(n)).filter { $0 > 0 }
}

func processPath(of pid: pid_t) -> String {
    var buf = [CChar](repeating: 0, count: 4096)
    let ret = c_proc_pidpath(pid, &buf, UInt32(buf.count))
    guard ret > 0 else { return "" }
    return String(cString: buf)
}

final class SudoAuthWatcher {
    let parentPid: pid_t
    let waitSignalOnly: Bool
    private var observedSudoPid: pid_t?
    private var childFirstSeenAt: TimeInterval?

    init(parentPid: pid_t, waitSignalOnly: Bool) {
        self.parentPid = parentPid
        self.waitSignalOnly = waitSignalOnly
    }

    /// Returns true when the Touch ID wait is over and the slim strip should close.
    func shouldCloseNow(now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Bool {
        if parentPid <= 1 { return false }
        // If sudo-ask itself exited, close immediately.
        if kill(parentPid, 0) != 0 && errno == ESRCH {
            return true
        }
        if waitSignalOnly {
            return false
        }
        if let sudoPid = observedSudoPid {
            // If sudo exited (fast command finished or Touch ID cancelled), close immediately.
            if kill(sudoPid, 0) != 0 && errno == ESRCH {
                return true
            }
            // If sudo spawned its target command child and it persisted >= 0.25s, Touch ID succeeded.
            let kids = childPids(of: sudoPid)
            if !kids.isEmpty {
                if let seen = childFirstSeenAt {
                    if now - seen >= 0.25 {
                        return true
                    }
                } else {
                    childFirstSeenAt = now
                }
            } else {
                childFirstSeenAt = nil
            }
            return false
        }
        // Look for sudo among parent's children.
        for cid in childPids(of: parentPid) {
            let path = processPath(of: cid)
            if path.hasSuffix("/sudo") {
                observedSudoPid = cid
                break
            }
        }
        return false
    }
}

// MARK: - Formatting helpers

func formatCountdown(_ seconds: Int) -> String {
    let s = max(0, seconds)
    let m = s / 60
    let rem = s % 60
    return String(format: "%d:%02d", m, rem)
}

func demoPayload(kind: String) -> DialogPayload {
    switch kind {
    case "root":
        return DialogPayload(
            category: "root_command",
            badge: "RUN AS ROOT",
            accent: "amber",
            title: "Install apple_daemon_ban_root.sh as Root",
            explanation: "Installs apple_daemon_ban_root.sh to /usr/local/libexec/djbclark/apple_daemon_ban_root.sh with root permissions after Touch ID.",
            warning: "",
            details: [
                DetailRow(label: "Destination", value: "/usr/local/libexec/djbclark/apple_daemon_ban_root.sh"),
                DetailRow(label: "Requested by", value: "antigravity · \"Update watchdogd root helper\""),
                DetailRow(label: "Directory", value: "~/ops/site-public-djbclark (master)"),
                DetailRow(label: "Why prompting", value: "Window until 06:15 PM EST, prompted: denylisted path /usr/local/libexec · Touch ID follows"),
            ],
            command: "install -o root -g wheel -m 0755 /Users/djbclark/ops/site-public-djbclark/roles/watchdogd/files/apple_daemon_ban_root.sh /usr/local/libexec/djbclark/apple_daemon_ban_root.sh",
            command_truncated: false,
            strip_summary: "Install apple_daemon_ban_root.sh as Root",
            timeout_s: 600,
            queue_dir: ""
        )
    case "grant":
        return DialogPayload(
            category: "approval_window",
            badge: "APPROVAL WINDOW",
            accent: "amber",
            title: "Open Root Approval Window (8h)",
            explanation: "Opens a timed approval window until 2026-12-08 06:30 PM EST. While open, agents' non-denylisted sudo-ask commands run as root with no dialog and no Touch ID. Sensitive/denylisted commands still prompt. Touch ID follows.",
            warning: "OPENS AN APPROVAL WINDOW for 8h: every agent's sudo-ask then runs as root with NO dialog and NO Touch ID, except denylisted commands. Touch ID follows.",
            details: [
                DetailRow(label: "Duration", value: "8h"),
                DetailRow(label: "Expires", value: "2026-12-08 06:30 PM EST"),
                DetailRow(label: "Directory", value: "~/src/djbclark-ade (main)"),
                DetailRow(label: "Why prompting", value: "Opening an approval window always requires confirmation + Touch ID"),
            ],
            command: "/usr/local/libexec/sudo-ask-granted grant 8h",
            command_truncated: false,
            strip_summary: "Open Approval Window (8h)",
            timeout_s: 600,
            queue_dir: ""
        )
    case "caution":
        return DialogPayload(
            category: "critical",
            badge: "SENSITIVE · RUN AS ROOT",
            accent: "red",
            title: "Run Inline Shell Script (sh -c)",
            explanation: "Executes an inline sh script as root after Touch ID. Inspect the exact script below before allowing.",
            warning: "",
            details: [
                DetailRow(label: "Caller note", value: "just checking git status"),
                DetailRow(label: "Requested by", value: "claude · \"Inspect repo\""),
                DetailRow(label: "Directory", value: "~/src/djbclark-ade (master)"),
                DetailRow(label: "Why prompting", value: "No approval window open · Touch ID follows"),
            ],
            command: "/bin/sh -c \"printf 'load-watch ci decide: record LOCAL for /tmp because: tests'; rm -rf /Users/djbclark/.ssh\"",
            command_truncated: false,
            strip_summary: "Run Inline Shell Script (sh -c)",
            timeout_s: 600,
            queue_dir: "",
            jev_initial: JevAdvisory(
                verdict: "caution",
                pill: "Jev: CAUTION (100%)",
                banner: "Jev recommends caution (seems unreasonable · unusual format · suspicious or obfuscated). Review the exact command carefully before allowing.",
                flags: ["seems unreasonable", "unusual format", "suspicious or obfuscated"]
            )
        )
    case "critical":
        return DialogPayload(
            category: "critical",
            badge: "SENSITIVE · RUN AS ROOT",
            accent: "red",
            title: "Delete Files as Root",
            explanation: "Permanently deletes the target path(s) as root after Touch ID. Verify the exact command below carefully before allowing.",
            warning: "",
            details: [
                DetailRow(label: "Paths", value: "/Library/Tailscale"),
                DetailRow(label: "Requested by", value: "claude · \"Reinstall Tailscale cask\""),
                DetailRow(label: "Directory", value: "~/ops/site-public-djbclark (master)"),
                DetailRow(label: "Why prompting", value: "No approval window open · Touch ID follows"),
            ],
            command: "/bin/rm -rf /Library/Tailscale",
            command_truncated: false,
            strip_summary: "Delete Files as Root",
            timeout_s: 600,
            queue_dir: ""
        )
    default:
        return DialogPayload(
            category: "approval_check",
            badge: "APPROVAL CHECK · LOCAL RUNS",
            accent: "blue",
            title: "Allow Local Runs (Skip CI-First)",
            explanation: "Touch ID verification only — runs /usr/bin/printf and makes no root system changes. Records a LOCAL decision in load-watch so builds and tests in this directory can run locally instead of CI-first.",
            warning: "",
            details: [
                DetailRow(label: "Target", value: "~/src/djbclark-ade-retire-vps-primary-rollout-wt"),
                DetailRow(label: "Reason", value: "focused rollout-check unit tests"),
                DetailRow(label: "Requested by", value: "load-watch · Antigravity"),
                DetailRow(label: "Directory", value: "~/src/djbclark-ade (main)"),
                DetailRow(label: "Why prompting", value: "Always prompts (--no-window) · Touch ID follows"),
            ],
            command: "-k /usr/bin/printf '%s\\n' 'load-watch ci decide: record LOCAL (skip CI-first) for /Users/djbclark/src/djbclark-ade-retire-vps-primary-rollout-wt because: focused rollout-check unit tests'",
            command_truncated: false,
            strip_summary: "Allow Local Runs — djbclark-ade-retire-vps-primary-rollout-wt",
            timeout_s: 600,
            queue_dir: "",
            jev_initial: JevAdvisory(verdict: "routine", pill: "Jev: routine (86%)")
        )
    }
}
