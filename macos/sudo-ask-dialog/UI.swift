import AppKit
import Foundation

// MARK: - Guarded floating panel (non-activating, Enter/Esc/Space/Cmd+Q swallowed)

final class GuardedPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }

    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        if event.type == .keyDown && swallowsKey(event.keyCode, modifiers: event.modifierFlags) {
            return true
        }
        return super.performKeyEquivalent(with: event)
    }

    override func keyDown(with event: NSEvent) {
        if swallowsKey(event.keyCode, modifiers: event.modifierFlags) {
            return
        }
        super.keyDown(with: event)
    }

    override func cancelOperation(_ sender: Any?) {
        // Esc must never decide Allow or Deny.
    }
}

// MARK: - Pill badge helper

final class PillBadgeView: NSView {
    private let label = NSTextField(labelWithString: "")

    init(text: String, textColor: NSColor, backgroundColor: NSColor, borderColor: NSColor? = nil) {
        super.init(frame: .zero)
        translatesAutoresizingMaskIntoConstraints = false
        wantsLayer = true
        layer?.cornerRadius = 5
        layer?.backgroundColor = backgroundColor.cgColor
        if let bc = borderColor {
            layer?.borderWidth = 0.75
            layer?.borderColor = bc.cgColor
        }
        label.stringValue = text
        label.font = NSFont.systemFont(ofSize: 10, weight: .semibold)
        label.textColor = textColor
        label.lineBreakMode = .byTruncatingTail
        label.translatesAutoresizingMaskIntoConstraints = false
        addSubview(label)
        NSLayoutConstraint.activate([
            label.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 7),
            label.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -7),
            label.topAnchor.constraint(equalTo: topAnchor, constant: 2.5),
            label.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -2.5),
        ])
    }

    required init?(coder: NSCoder) { fatalError("unused") }

    func update(text: String) {
        label.stringValue = text
    }

    func restyle(text: String, textColor: NSColor, backgroundColor: NSColor, borderColor: NSColor? = nil) {
        label.stringValue = text
        label.textColor = textColor
        layer?.backgroundColor = backgroundColor.cgColor
        if let bc = borderColor {
            layer?.borderWidth = 0.75
            layer?.borderColor = bc.cgColor
        } else {
            layer?.borderWidth = 0
            layer?.borderColor = nil
        }
    }
}

// MARK: - Main Dialog Controller

final class SudoAskDialogController: NSObject, NSApplicationDelegate, NSWindowDelegate {
    let payload: DialogPayload
    let decisionFile: String?
    let parentPid: pid_t
    let waitSignalOnly: Bool
    let demoMode: Bool
    let demoStartInStrip: Bool
    let queue: QueueCoordinator?

    private var panel: GuardedPanel!
    private var visualEffect: NSVisualEffectView!
    private var rootStack: NSStackView!
    private var accentBar: NSView!
    private var countdownLabel: NSTextField!
    private var queueBadge: PillBadgeView!
    private var jevBadge: PillBadgeView!
    private var jevCautionBox: NSView?
    private var jevCautionLabel: NSTextField?
    private var stripQueueBadge: PillBadgeView?
    private var copyButton: NSButton!
    private var hideButton: NSButton!
    private var denyButton: NSButton!
    private var allowButton: NSButton!

    private var grace = ClickGrace(graceDuration: 0.30)
    private var deadline: Date!
    private var tickTimer: Timer?
    private var jevPollTimer: Timer?
    private var jevPollDeadline: Date?
    private var jevApplied = false
    private var hideTimer: Timer?
    private var stripTimer: Timer?
    private var stripTimeoutTimer: Timer?
    private var decided = false
    private var inStripMode = false
    private var authWatcher: SudoAuthWatcher?
    private var sigSources: [DispatchSourceSignal] = []

    private let dialogWidth: CGFloat = 560

    init(
        payload: DialogPayload,
        decisionFile: String?,
        parentPid: pid_t,
        waitSignalOnly: Bool,
        demoMode: Bool,
        demoStartInStrip: Bool = false,
        queue: QueueCoordinator?
    ) {
        self.payload = payload
        self.decisionFile = decisionFile
        self.parentPid = parentPid
        self.waitSignalOnly = waitSignalOnly
        self.demoMode = demoMode
        self.demoStartInStrip = demoStartInStrip
        self.queue = queue
        super.init()
    }

    // MARK: - Accent styling

    private func accentColor() -> NSColor {
        switch payload.accent {
        case "blue":   return NSColor.systemBlue
        case "purple": return NSColor.systemPurple
        case "red":    return NSColor.systemRed
        default:       return NSColor.systemOrange
        }
    }

    private func symbolName() -> String {
        switch payload.category {
        case "approval_check":  return "touchid"
        case "approval_window": return "clock.badge.exclamationmark"
        case "critical":        return "exclamationmark.shield.fill"
        default:                return "terminal.fill"
        }
    }

    // MARK: - App lifecycle

    func applicationDidFinishLaunching(_ notification: Notification) {
        installMinimalEditMenu()
        installSignalHandlers()

        deadline = Date().addingTimeInterval(TimeInterval(max(1, payload.timeout_s)))

        let style: NSWindow.StyleMask = [.titled, .fullSizeContentView, .nonactivatingPanel]
        panel = GuardedPanel(
            contentRect: NSRect(x: 0, y: 0, width: dialogWidth, height: 320),
            styleMask: style,
            backing: .buffered,
            defer: false
        )
        panel.title = "sudo-ask"
        panel.titleVisibility = .hidden
        panel.titlebarAppearsTransparent = true
        panel.standardWindowButton(.closeButton)?.isHidden = true
        panel.standardWindowButton(.miniaturizeButton)?.isHidden = true
        panel.standardWindowButton(.zoomButton)?.isHidden = true
        panel.isMovable = false
        panel.isMovableByWindowBackground = false
        panel.becomesKeyOnlyIfNeeded = true
        panel.hidesOnDeactivate = false
        panel.level = .floating
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.isReleasedWhenClosed = false
        panel.delegate = self

        visualEffect = NSVisualEffectView()
        visualEffect.material = .hudWindow
        visualEffect.blendingMode = .behindWindow
        visualEffect.state = .active
        visualEffect.translatesAutoresizingMaskIntoConstraints = false
        panel.contentView = visualEffect

        if demoStartInStrip {
            decided = true
            transitionToTouchIdStrip()
            return
        }

        buildFullDialogUI()
        positionFullDialog()

        // Arm click grace so a stray mouse click right as the dialog appears never decides.
        setActionButtonsEnabled(false)
        grace.arm()
        DispatchQueue.main.asyncAfter(deadline: .now() + grace.graceDuration + 0.02) { [weak self] in
            guard let self = self, !self.decided else { return }
            self.setActionButtonsEnabled(true)
        }

        panel.orderFrontRegardless()

        NotificationCenter.default.addObserver(
            self,
            selector: #selector(screenParametersChanged),
            name: NSApplication.didChangeScreenParametersNotification,
            object: nil
        )

        tickTimer = Timer.scheduledTimer(
            timeInterval: 1.0,
            target: self,
            selector: #selector(handleTick),
            userInfo: nil,
            repeats: true
        )
        refreshQueueBadge()
        if let initial = payload.jev_initial {
            applyJevAdvisory(initial, triggerGrace: false)
        } else if let path = payload.jev_result_file, !path.isEmpty {
            startJevPolling()
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        return false
    }

    private func installMinimalEditMenu() {
        let mainMenu = NSMenu()
        let appItem = NSMenuItem()
        appItem.submenu = NSMenu(title: "sudo-ask")
        mainMenu.addItem(appItem)

        let editItem = NSMenuItem()
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = editMenu
        mainMenu.addItem(editItem)
        NSApp.mainMenu = mainMenu
    }

    private func installSignalHandlers() {
        for sig in [SIGTERM, SIGINT] {
            signal(sig, SIG_IGN)
            let src = DispatchSource.makeSignalSource(signal: sig, queue: .main)
            src.setEventHandler { [weak self] in
                self?.terminateCleanly(writeDecisionIfUndecided: nil, exitCode: 0)
            }
            src.resume()
            sigSources.append(src)
        }
    }

    // MARK: - Build Full Dialog UI

    private func buildFullDialogUI() {
        visualEffect.subviews.forEach { $0.removeFromSuperview() }

        let accent = accentColor()

        // 3pt top accent bar
        accentBar = NSView()
        accentBar.translatesAutoresizingMaskIntoConstraints = false
        accentBar.wantsLayer = true
        accentBar.layer?.backgroundColor = accent.cgColor
        visualEffect.addSubview(accentBar)

        rootStack = NSStackView()
        rootStack.orientation = .vertical
        rootStack.alignment = .leading
        rootStack.spacing = 10
        rootStack.translatesAutoresizingMaskIntoConstraints = false
        visualEffect.addSubview(rootStack)

        NSLayoutConstraint.activate([
            accentBar.topAnchor.constraint(equalTo: visualEffect.topAnchor),
            accentBar.leadingAnchor.constraint(equalTo: visualEffect.leadingAnchor),
            accentBar.trailingAnchor.constraint(equalTo: visualEffect.trailingAnchor),
            accentBar.heightAnchor.constraint(equalToConstant: 3.5),

            rootStack.topAnchor.constraint(equalTo: accentBar.bottomAnchor, constant: 12),
            rootStack.leadingAnchor.constraint(equalTo: visualEffect.leadingAnchor, constant: 16),
            rootStack.trailingAnchor.constraint(equalTo: visualEffect.trailingAnchor, constant: -16),
            rootStack.bottomAnchor.constraint(equalTo: visualEffect.bottomAnchor, constant: -14),
        ])

        // 1. Header Row: [Icon] [Badge + Title] [Spacer] [Queue badge + Countdown]
        let headerRow = NSStackView()
        headerRow.orientation = .horizontal
        headerRow.alignment = .top
        headerRow.spacing = 12
        headerRow.translatesAutoresizingMaskIntoConstraints = false

        let iconContainer = NSView()
        iconContainer.translatesAutoresizingMaskIntoConstraints = false
        iconContainer.wantsLayer = true
        iconContainer.layer?.cornerRadius = 9
        iconContainer.layer?.backgroundColor = accent.withAlphaComponent(0.16).cgColor
        NSLayoutConstraint.activate([
            iconContainer.widthAnchor.constraint(equalToConstant: 38),
            iconContainer.heightAnchor.constraint(equalToConstant: 38),
        ])

        let iconView = NSImageView()
        iconView.translatesAutoresizingMaskIntoConstraints = false
        if let sym = NSImage(systemSymbolName: symbolName(), accessibilityDescription: payload.badge) {
            let cfg = NSImage.SymbolConfiguration(pointSize: 19, weight: .semibold)
            iconView.image = sym.withSymbolConfiguration(cfg)
            iconView.contentTintColor = accent
        }
        iconContainer.addSubview(iconView)
        NSLayoutConstraint.activate([
            iconView.centerXAnchor.constraint(equalTo: iconContainer.centerXAnchor),
            iconView.centerYAnchor.constraint(equalTo: iconContainer.centerYAnchor),
        ])

        let titleCol = NSStackView()
        titleCol.orientation = .vertical
        titleCol.alignment = .leading
        titleCol.spacing = 4
        titleCol.translatesAutoresizingMaskIntoConstraints = false

        let badgeRow = NSStackView()
        badgeRow.orientation = .horizontal
        badgeRow.alignment = .centerY
        badgeRow.spacing = 6
        badgeRow.translatesAutoresizingMaskIntoConstraints = false

        let catBadge = PillBadgeView(
            text: sanitizeDisplayText(payload.badge),
            textColor: accent,
            backgroundColor: accent.withAlphaComponent(0.14),
            borderColor: accent.withAlphaComponent(0.30)
        )
        badgeRow.addArrangedSubview(catBadge)

        jevBadge = PillBadgeView(
            text: "Jev: checking…",
            textColor: NSColor.secondaryLabelColor,
            backgroundColor: NSColor.labelColor.withAlphaComponent(0.07),
            borderColor: NSColor.separatorColor.withAlphaComponent(0.7)
        )
        let hasJevSource = (payload.jev_initial != nil) || !(payload.jev_result_file ?? "").isEmpty
        jevBadge.isHidden = !hasJevSource
        badgeRow.addArrangedSubview(jevBadge)

        queueBadge = PillBadgeView(
            text: "+1 more waiting",
            textColor: NSColor.secondaryLabelColor,
            backgroundColor: NSColor.labelColor.withAlphaComponent(0.08),
            borderColor: NSColor.separatorColor
        )
        queueBadge.isHidden = true
        badgeRow.addArrangedSubview(queueBadge)

        let titleField = NSTextField(wrappingLabelWithString: sanitizeDisplayText(payload.title))
        titleField.font = NSFont.systemFont(ofSize: 15, weight: .semibold)
        titleField.textColor = NSColor.labelColor
        titleField.maximumNumberOfLines = 2
        titleField.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        titleCol.addArrangedSubview(badgeRow)
        titleCol.addArrangedSubview(titleField)

        countdownLabel = NSTextField(labelWithString: formatCountdown(payload.timeout_s))
        countdownLabel.font = NSFont.monospacedDigitSystemFont(ofSize: 11, weight: .medium)
        countdownLabel.textColor = NSColor.tertiaryLabelColor
        countdownLabel.alignment = .right
        countdownLabel.toolTip = "Time remaining before this request automatically fails closed"
        countdownLabel.setContentHuggingPriority(.required, for: .horizontal)
        countdownLabel.setContentCompressionResistancePriority(.required, for: .horizontal)

        let spacer = NSView()
        spacer.translatesAutoresizingMaskIntoConstraints = false
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)

        headerRow.addArrangedSubview(iconContainer)
        headerRow.addArrangedSubview(titleCol)
        headerRow.addArrangedSubview(spacer)
        headerRow.addArrangedSubview(countdownLabel)

        rootStack.addArrangedSubview(headerRow)
        headerRow.widthAnchor.constraint(equalTo: rootStack.widthAnchor).isActive = true

        // 1b. Dynamic Jev Caution Banner (hidden unless Jev flags caution)
        let jBox = NSView()
        jBox.translatesAutoresizingMaskIntoConstraints = false
        jBox.wantsLayer = true
        jBox.layer?.cornerRadius = 8
        jBox.layer?.backgroundColor = NSColor.systemRed.withAlphaComponent(0.20).cgColor
        jBox.layer?.borderWidth = 1.5
        jBox.layer?.borderColor = NSColor.systemRed.withAlphaComponent(0.75).cgColor
        jBox.isHidden = true

        let jRow = NSStackView()
        jRow.orientation = .horizontal
        jRow.alignment = .top
        jRow.spacing = 10
        jRow.translatesAutoresizingMaskIntoConstraints = false

        let jIcon = NSImageView()
        jIcon.translatesAutoresizingMaskIntoConstraints = false
        if let sym = NSImage(systemSymbolName: "exclamationmark.triangle.fill", accessibilityDescription: "Jev Caution") {
            jIcon.image = sym.withSymbolConfiguration(NSImage.SymbolConfiguration(pointSize: 18, weight: .bold))
            jIcon.contentTintColor = NSColor.systemRed
        }
        jIcon.setContentHuggingPriority(.required, for: .horizontal)

        let jCol = NSStackView()
        jCol.orientation = .vertical
        jCol.alignment = .leading
        jCol.spacing = 2
        jCol.translatesAutoresizingMaskIntoConstraints = false

        let jHead = NSTextField(labelWithString: "CAUTION — JEV FLAGGED THIS REQUEST")
        jHead.font = NSFont.systemFont(ofSize: 11.5, weight: .bold)
        jHead.textColor = NSColor.systemRed

        let jBody = NSTextField(wrappingLabelWithString: "")
        jBody.font = NSFont.systemFont(ofSize: 12, weight: .medium)
        jBody.textColor = NSColor.labelColor
        jBody.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        jevCautionLabel = jBody

        jCol.addArrangedSubview(jHead)
        jCol.addArrangedSubview(jBody)
        jRow.addArrangedSubview(jIcon)
        jRow.addArrangedSubview(jCol)
        jBox.addSubview(jRow)
        NSLayoutConstraint.activate([
            jRow.topAnchor.constraint(equalTo: jBox.topAnchor, constant: 9),
            jRow.bottomAnchor.constraint(equalTo: jBox.bottomAnchor, constant: -9),
            jRow.leadingAnchor.constraint(equalTo: jBox.leadingAnchor, constant: 11),
            jRow.trailingAnchor.constraint(equalTo: jBox.trailingAnchor, constant: -11),
        ])
        jevCautionBox = jBox
        rootStack.addArrangedSubview(jBox)
        jBox.widthAnchor.constraint(equalTo: rootStack.widthAnchor).isActive = true

        // 2. Optional Warning Banner
        let cleanWarn = sanitizeDisplayText(payload.warning).trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanWarn.isEmpty {
            let warnBox = NSView()
            warnBox.translatesAutoresizingMaskIntoConstraints = false
            warnBox.wantsLayer = true
            warnBox.layer?.cornerRadius = 7
            let warnColor = payload.accent == "red" ? NSColor.systemRed : NSColor.systemOrange
            warnBox.layer?.backgroundColor = warnColor.withAlphaComponent(0.14).cgColor
            warnBox.layer?.borderWidth = 1
            warnBox.layer?.borderColor = warnColor.withAlphaComponent(0.38).cgColor

            let warnStack = NSStackView()
            warnStack.orientation = .horizontal
            warnStack.alignment = .top
            warnStack.spacing = 8
            warnStack.translatesAutoresizingMaskIntoConstraints = false

            let warnIcon = NSImageView()
            warnIcon.translatesAutoresizingMaskIntoConstraints = false
            if let sym = NSImage(systemSymbolName: "exclamationmark.triangle.fill", accessibilityDescription: "Warning") {
                warnIcon.image = sym.withSymbolConfiguration(NSImage.SymbolConfiguration(pointSize: 13, weight: .semibold))
                warnIcon.contentTintColor = warnColor
            }
            warnIcon.setContentHuggingPriority(.required, for: .horizontal)

            let warnLabel = NSTextField(wrappingLabelWithString: cleanWarn)
            warnLabel.font = NSFont.systemFont(ofSize: 12, weight: .medium)
            warnLabel.textColor = NSColor.labelColor
            warnLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

            warnStack.addArrangedSubview(warnIcon)
            warnStack.addArrangedSubview(warnLabel)
            warnBox.addSubview(warnStack)
            NSLayoutConstraint.activate([
                warnStack.topAnchor.constraint(equalTo: warnBox.topAnchor, constant: 8),
                warnStack.bottomAnchor.constraint(equalTo: warnBox.bottomAnchor, constant: -8),
                warnStack.leadingAnchor.constraint(equalTo: warnBox.leadingAnchor, constant: 10),
                warnStack.trailingAnchor.constraint(equalTo: warnBox.trailingAnchor, constant: -10),
            ])
            rootStack.addArrangedSubview(warnBox)
            warnBox.widthAnchor.constraint(equalTo: rootStack.widthAnchor).isActive = true
        }

        // 3. Plain-English Explanation
        let cleanExp = sanitizeDisplayText(payload.explanation).trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanExp.isEmpty {
            let expField = NSTextField(wrappingLabelWithString: cleanExp)
            expField.font = NSFont.systemFont(ofSize: 12.5, weight: .regular)
            expField.textColor = NSColor.secondaryLabelColor
            expField.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
            rootStack.addArrangedSubview(expField)
            expField.widthAnchor.constraint(equalTo: rootStack.widthAnchor).isActive = true
        }

        // 4. Structured Context Card
        if !payload.details.isEmpty {
            let card = NSView()
            card.translatesAutoresizingMaskIntoConstraints = false
            card.wantsLayer = true
            card.layer?.cornerRadius = 7
            card.layer?.backgroundColor = NSColor.labelColor.withAlphaComponent(0.05).cgColor
            card.layer?.borderWidth = 0.75
            card.layer?.borderColor = NSColor.separatorColor.withAlphaComponent(0.55).cgColor

            let rowsStack = NSStackView()
            rowsStack.orientation = .vertical
            rowsStack.alignment = .leading
            rowsStack.spacing = 4.5
            rowsStack.translatesAutoresizingMaskIntoConstraints = false

            for row in payload.details {
                let line = NSStackView()
                line.orientation = .horizontal
                line.alignment = .top
                line.spacing = 8
                line.translatesAutoresizingMaskIntoConstraints = false

                let kField = NSTextField(labelWithString: sanitizeDisplayText(row.label))
                kField.font = NSFont.systemFont(ofSize: 11.5, weight: .medium)
                kField.textColor = NSColor.tertiaryLabelColor
                kField.alignment = .right
                kField.translatesAutoresizingMaskIntoConstraints = false
                kField.widthAnchor.constraint(equalToConstant: 92).isActive = true
                kField.setContentHuggingPriority(.required, for: .horizontal)

                let vField = NSTextField(wrappingLabelWithString: sanitizeDisplayText(row.value))
                vField.font = NSFont.systemFont(ofSize: 11.5, weight: .regular)
                vField.textColor = NSColor.labelColor
                vField.isSelectable = true
                vField.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
                if let tip = row.tooltip, !tip.isEmpty {
                    vField.toolTip = sanitizeDisplayText(tip)
                }

                line.addArrangedSubview(kField)
                line.addArrangedSubview(vField)
                rowsStack.addArrangedSubview(line)
                line.widthAnchor.constraint(equalTo: rowsStack.widthAnchor).isActive = true
            }

            card.addSubview(rowsStack)
            NSLayoutConstraint.activate([
                rowsStack.topAnchor.constraint(equalTo: card.topAnchor, constant: 8),
                rowsStack.bottomAnchor.constraint(equalTo: card.bottomAnchor, constant: -8),
                rowsStack.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 10),
                rowsStack.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -10),
            ])
            rootStack.addArrangedSubview(card)
            card.widthAnchor.constraint(equalTo: rootStack.widthAnchor).isActive = true
        }

        // 5. Exact Command Header + Scrollable Monospace Box (never hidden, never cut at 700 chars)
        let cmdHeader = NSStackView()
        cmdHeader.orientation = .horizontal
        cmdHeader.alignment = .centerY
        cmdHeader.translatesAutoresizingMaskIntoConstraints = false

        let cmdCaption = NSTextField(labelWithString: "EXACT COMMAND")
        cmdCaption.font = NSFont.systemFont(ofSize: 10, weight: .semibold)
        cmdCaption.textColor = NSColor.tertiaryLabelColor

        let cmdSpacer = NSView()
        cmdSpacer.translatesAutoresizingMaskIntoConstraints = false
        cmdSpacer.setContentHuggingPriority(.defaultLow, for: .horizontal)

        copyButton = NSButton(title: "Copy", target: self, action: #selector(copyCommand))
        copyButton.bezelStyle = .inline
        copyButton.controlSize = .small
        copyButton.font = NSFont.systemFont(ofSize: 10.5, weight: .medium)
        copyButton.keyEquivalent = ""

        cmdHeader.addArrangedSubview(cmdCaption)
        cmdHeader.addArrangedSubview(cmdSpacer)
        cmdHeader.addArrangedSubview(copyButton)
        rootStack.addArrangedSubview(cmdHeader)
        cmdHeader.widthAnchor.constraint(equalTo: rootStack.widthAnchor).isActive = true

        let cmdBox = NSView()
        cmdBox.translatesAutoresizingMaskIntoConstraints = false
        cmdBox.wantsLayer = true
        cmdBox.layer?.cornerRadius = 6
        cmdBox.layer?.backgroundColor = NSColor.textBackgroundColor.withAlphaComponent(0.55).cgColor
        cmdBox.layer?.borderWidth = 0.75
        cmdBox.layer?.borderColor = NSColor.separatorColor.withAlphaComponent(0.7).cgColor

        let scroll = NSScrollView()
        scroll.translatesAutoresizingMaskIntoConstraints = false
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = false
        scroll.borderType = .noBorder
        scroll.drawsBackground = false
        scroll.autohidesScrollers = true

        let textWidth = dialogWidth - 48
        let textView = NSTextView(frame: NSRect(x: 0, y: 0, width: textWidth, height: 36))
        textView.isEditable = false
        textView.isSelectable = true
        textView.drawsBackground = false
        textView.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        textView.textColor = NSColor.labelColor
        textView.textContainerInset = NSSize(width: 6, height: 6)
        textView.isVerticallyResizable = true
        textView.isHorizontallyResizable = false
        textView.autoresizingMask = [.width]
        textView.textContainer?.lineFragmentPadding = 2
        textView.textContainer?.widthTracksTextView = true
        textView.textContainer?.containerSize = NSSize(width: textWidth - 12, height: CGFloat.greatestFiniteMagnitude)
        textView.string = payload.command

        // Compute ideal height for command text (min 38pt, max 120pt) so every line is visible from line 1.
        textView.layoutManager?.ensureLayout(for: textView.textContainer!)
        let usedRect = textView.layoutManager?.usedRect(for: textView.textContainer!) ?? NSRect(x: 0, y: 0, width: textWidth, height: 24)
        let contentH = ceil(usedRect.height) + 16
        let cmdHeight = min(max(contentH, 38), 120)
        textView.frame = NSRect(x: 0, y: 0, width: textWidth, height: max(contentH, cmdHeight))

        scroll.documentView = textView
        cmdBox.addSubview(scroll)

        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: cmdBox.topAnchor),
            scroll.bottomAnchor.constraint(equalTo: cmdBox.bottomAnchor),
            scroll.leadingAnchor.constraint(equalTo: cmdBox.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: cmdBox.trailingAnchor),
            cmdBox.heightAnchor.constraint(equalToConstant: cmdHeight),
        ])
        rootStack.addArrangedSubview(cmdBox)
        cmdBox.widthAnchor.constraint(equalTo: rootStack.widthAnchor).isActive = true

        // Always start scrolled to the very top of the command so line 1 is never clipped.
        DispatchQueue.main.async {
            textView.scroll(NSPoint(x: 0, y: 0))
            scroll.contentView.scroll(to: NSPoint(x: 0, y: 0))
            scroll.reflectScrolledClipView(scroll.contentView)
        }

        // 6. Action Footer: [Hide 15s] [Key hint] [Spacer] [Deny] [Allow]
        let footer = NSStackView()
        footer.orientation = .horizontal
        footer.alignment = .centerY
        footer.spacing = 8
        footer.translatesAutoresizingMaskIntoConstraints = false

        hideButton = NSButton(title: "Hide 15s", target: self, action: #selector(hideTemporarily))
        hideButton.bezelStyle = .rounded
        hideButton.controlSize = .regular
        hideButton.keyEquivalent = ""
        hideButton.toolTip = "Temporarily hide this window for 15 seconds without deciding"

        let hint = NSTextField(labelWithString: "Click only · Enter & Esc disabled")
        hint.font = NSFont.systemFont(ofSize: 10.5, weight: .regular)
        hint.textColor = NSColor.tertiaryLabelColor

        let footSpacer = NSView()
        footSpacer.translatesAutoresizingMaskIntoConstraints = false
        footSpacer.setContentHuggingPriority(.defaultLow, for: .horizontal)

        denyButton = NSButton(title: "Deny", target: self, action: #selector(denyClicked))
        denyButton.bezelStyle = .rounded
        denyButton.controlSize = .large
        denyButton.keyEquivalent = ""

        allowButton = NSButton(title: "Allow", target: self, action: #selector(allowClicked))
        allowButton.isBordered = false
        allowButton.wantsLayer = true
        allowButton.layer?.cornerRadius = 14
        allowButton.layer?.backgroundColor = accent.cgColor
        allowButton.attributedTitle = NSAttributedString(
            string: "Allow",
            attributes: [
                .font: NSFont.systemFont(ofSize: 13, weight: .semibold),
                .foregroundColor: NSColor.white,
            ]
        )
        allowButton.translatesAutoresizingMaskIntoConstraints = false
        allowButton.widthAnchor.constraint(equalToConstant: 78).isActive = true
        allowButton.heightAnchor.constraint(equalToConstant: 28).isActive = true
        allowButton.keyEquivalent = ""

        footer.addArrangedSubview(hideButton)
        footer.addArrangedSubview(hint)
        footer.addArrangedSubview(footSpacer)
        footer.addArrangedSubview(denyButton)
        footer.addArrangedSubview(allowButton)

        rootStack.addArrangedSubview(footer)
        footer.widthAnchor.constraint(equalTo: rootStack.widthAnchor).isActive = true
    }

    private func positionFullDialog() {
        visualEffect.layoutSubtreeIfNeeded()
        let fitting = visualEffect.fittingSize
        let screen = targetScreen()
        let vis = screen?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        let frame = topCenterFrame(
            visibleFrame: vis,
            desiredWidth: dialogWidth,
            desiredHeight: fitting.height
        )
        panel.setFrame(frame, display: true)
    }

    // MARK: - Slim Read-Only Touch ID Strip Mode

    private func transitionToTouchIdStrip() {
        inStripMode = true
        tickTimer?.invalidate()
        jevPollTimer?.invalidate()
        hideTimer?.invalidate()

        let accent = accentColor()
        visualEffect.subviews.forEach { $0.removeFromSuperview() }

        let bar = NSView()
        bar.translatesAutoresizingMaskIntoConstraints = false
        bar.wantsLayer = true
        bar.layer?.backgroundColor = accent.cgColor
        visualEffect.addSubview(bar)

        let row = NSStackView()
        row.orientation = .horizontal
        row.alignment = .centerY
        row.spacing = 10
        row.translatesAutoresizingMaskIntoConstraints = false

        let icon = NSImageView()
        icon.translatesAutoresizingMaskIntoConstraints = false
        if let sym = NSImage(systemSymbolName: "touchid", accessibilityDescription: "Touch ID") {
            icon.image = sym.withSymbolConfiguration(NSImage.SymbolConfiguration(pointSize: 16, weight: .semibold))
            icon.contentTintColor = accent
        }
        icon.setContentHuggingPriority(.required, for: .horizontal)

        let status = NSTextField(labelWithString: "Waiting for Touch ID")
        status.font = NSFont.systemFont(ofSize: 12.5, weight: .semibold)
        status.textColor = NSColor.labelColor
        status.setContentHuggingPriority(.required, for: .horizontal)

        let sep = NSTextField(labelWithString: "·")
        sep.font = NSFont.systemFont(ofSize: 12.5, weight: .regular)
        sep.textColor = NSColor.tertiaryLabelColor
        sep.setContentHuggingPriority(.required, for: .horizontal)

        let summary = NSTextField(labelWithString: sanitizeDisplayText(payload.strip_summary))
        summary.font = NSFont.systemFont(ofSize: 12, weight: .regular)
        summary.textColor = NSColor.secondaryLabelColor
        summary.lineBreakMode = .byTruncatingTail
        summary.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let sBadge = PillBadgeView(
            text: "+1 waiting",
            textColor: NSColor.secondaryLabelColor,
            backgroundColor: NSColor.labelColor.withAlphaComponent(0.08),
            borderColor: NSColor.separatorColor
        )
        sBadge.isHidden = true
        stripQueueBadge = sBadge

        row.addArrangedSubview(icon)
        row.addArrangedSubview(status)
        row.addArrangedSubview(sep)
        row.addArrangedSubview(summary)
        row.addArrangedSubview(sBadge)
        visualEffect.addSubview(row)

        NSLayoutConstraint.activate([
            bar.topAnchor.constraint(equalTo: visualEffect.topAnchor),
            bar.leadingAnchor.constraint(equalTo: visualEffect.leadingAnchor),
            bar.trailingAnchor.constraint(equalTo: visualEffect.trailingAnchor),
            bar.heightAnchor.constraint(equalToConstant: 3),

            row.topAnchor.constraint(equalTo: bar.bottomAnchor, constant: 4),
            row.bottomAnchor.constraint(equalTo: visualEffect.bottomAnchor, constant: -4),
            row.leadingAnchor.constraint(equalTo: visualEffect.leadingAnchor, constant: 14),
            row.trailingAnchor.constraint(equalTo: visualEffect.trailingAnchor, constant: -14),
        ])

        let vis = targetScreen()?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        let target = stripFrame(visibleFrame: vis, desiredWidth: 500, height: 46)
        panel.setFrame(target, display: true, animate: true)
        panel.orderFrontRegardless()
        refreshQueueBadge()

        if demoMode {
            // In demo mode, show the Touch ID strip for 3.5 seconds then exit cleanly.
            DispatchQueue.main.asyncAfter(deadline: .now() + 3.5) { [weak self] in
                self?.terminateCleanly(writeDecisionIfUndecided: nil, exitCode: 0)
            }
            return
        }

        // Start watching sudo's authentication completion + 120s hard safety cap.
        authWatcher = SudoAuthWatcher(parentPid: parentPid, waitSignalOnly: waitSignalOnly)
        stripTimer = Timer.scheduledTimer(
            timeInterval: 0.15,
            target: self,
            selector: #selector(checkSudoAuthFinished),
            userInfo: nil,
            repeats: true
        )
        stripTimeoutTimer = Timer.scheduledTimer(
            timeInterval: 120.0,
            target: self,
            selector: #selector(stripTimedOut),
            userInfo: nil,
            repeats: false
        )
    }

    // MARK: - Actions & Timers

    private func setActionButtonsEnabled(_ enabled: Bool) {
        denyButton?.isEnabled = enabled
        allowButton?.isEnabled = enabled
        allowButton?.alphaValue = enabled ? 1.0 : 0.45
    }

    @objc private func screenParametersChanged() {
        let vis = targetScreen()?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        if inStripMode {
            panel.setFrame(stripFrame(visibleFrame: vis, desiredWidth: 500, height: 46), display: true)
        } else {
            positionFullDialog()
        }
    }

    @objc private func handleTick() {
        guard !decided else { return }
        let rem = Int(ceil(deadline.timeIntervalSinceNow))
        if rem <= 0 {
            decided = true
            terminateCleanly(writeDecisionIfUndecided: "TIMEOUT", exitCode: 0)
            return
        }
        countdownLabel.stringValue = formatCountdown(rem)
        refreshQueueBadge()
        if let initial = payload.jev_initial {
            applyJevAdvisory(initial, triggerGrace: false)
        } else if let path = payload.jev_result_file, !path.isEmpty {
            startJevPolling()
        }
    }

    private func startJevPolling() {
        jevPollDeadline = Date().addingTimeInterval(3.8)
        jevPollTimer?.invalidate()
        jevPollTimer = Timer.scheduledTimer(
            timeInterval: 0.10,
            target: self,
            selector: #selector(pollJevResult),
            userInfo: nil,
            repeats: true
        )
    }

    @objc private func pollJevResult() {
        guard !decided, !inStripMode, !jevApplied else {
            jevPollTimer?.invalidate()
            return
        }
        if let path = payload.jev_result_file,
           let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
           let adv = try? JSONDecoder().decode(JevAdvisory.self, from: data) {
            jevPollTimer?.invalidate()
            applyJevAdvisory(adv, triggerGrace: true)
            return
        }
        if let dl = jevPollDeadline, Date() >= dl {
            jevPollTimer?.invalidate()
            applyJevAdvisory(JevAdvisory(verdict: "unavailable", pill: "Jev: unavailable"), triggerGrace: false)
        }
    }

    private func applyJevAdvisory(_ adv: JevAdvisory, triggerGrace: Bool) {
        jevApplied = true
        jevBadge?.isHidden = false
        let pillText = sanitizeDisplayText(adv.pill)
        switch adv.verdict {
        case "routine":
            jevBadge?.restyle(
                text: pillText,
                textColor: NSColor.systemGreen,
                backgroundColor: NSColor.systemGreen.withAlphaComponent(0.14),
                borderColor: NSColor.systemGreen.withAlphaComponent(0.32)
            )
        case "unsure":
            jevBadge?.restyle(
                text: pillText,
                textColor: NSColor.systemOrange,
                backgroundColor: NSColor.systemOrange.withAlphaComponent(0.14),
                borderColor: NSColor.systemOrange.withAlphaComponent(0.32)
            )
        case "caution":
            jevBadge?.restyle(
                text: "⚠ " + pillText,
                textColor: NSColor.white,
                backgroundColor: NSColor.systemRed,
                borderColor: NSColor.systemRed
            )
            let bannerText = sanitizeDisplayText(
                adv.banner.isEmpty
                    ? "Jev recommends caution on this request. Review the exact command carefully before allowing."
                    : adv.banner
            )
            jevCautionLabel?.stringValue = bannerText
            jevCautionBox?.isHidden = false
            accentBar?.layer?.backgroundColor = NSColor.systemRed.cgColor
            allowButton?.layer?.backgroundColor = NSColor.systemRed.cgColor
            positionFullDialog()
            if triggerGrace {
                // Re-arm brief click grace so a click in flight cannot bypass a fresh caution warning.
                setActionButtonsEnabled(false)
                var cautionGrace = ClickGrace(graceDuration: 0.40)
                cautionGrace.arm()
                grace = cautionGrace
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.42) { [weak self] in
                    guard let self = self, !self.decided else { return }
                    self.setActionButtonsEnabled(true)
                }
            }
        default:
            jevBadge?.restyle(
                text: pillText.isEmpty ? "Jev: unavailable" : pillText,
                textColor: NSColor.tertiaryLabelColor,
                backgroundColor: NSColor.labelColor.withAlphaComponent(0.06),
                borderColor: NSColor.separatorColor.withAlphaComponent(0.5)
            )
        }
    }

    private func refreshQueueBadge() {
        let n = QueueCoordinator.countLiveWaiters(in: payload.queue_dir)
        if n > 0 {
            queueBadge?.update(text: "+\(n) more waiting")
            queueBadge?.isHidden = false
            stripQueueBadge?.update(text: "+\(n) waiting")
            stripQueueBadge?.isHidden = false
        } else {
            queueBadge?.isHidden = true
            stripQueueBadge?.isHidden = true
        }
    }

    @objc private func copyCommand() {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(payload.command, forType: .string)
        copyButton.title = "Copied"
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) { [weak self] in
            self?.copyButton?.title = "Copy"
        }
    }

    @objc private func hideTemporarily() {
        guard !decided else { return }
        panel.orderOut(nil)
        hideTimer?.invalidate()
        hideTimer = Timer.scheduledTimer(
            timeInterval: 15.0,
            target: self,
            selector: #selector(reappearAfterHide),
            userInfo: nil,
            repeats: false
        )
    }

    @objc private func reappearAfterHide() {
        guard !decided else { return }
        positionFullDialog()
        setActionButtonsEnabled(false)
        grace.arm()
        panel.orderFrontRegardless()
        DispatchQueue.main.asyncAfter(deadline: .now() + grace.graceDuration + 0.02) { [weak self] in
            guard let self = self, !self.decided else { return }
            self.setActionButtonsEnabled(true)
        }
    }

    @objc private func denyClicked() {
        guard !decided, grace.isReady() else { return }
        decided = true
        terminateCleanly(writeDecisionIfUndecided: "DENY", exitCode: 0)
    }

    @objc private func allowClicked() {
        guard !decided, grace.isReady() else { return }
        decided = true
        transitionToTouchIdStrip()
        // Notify sudo-ask AFTER transitioning to strip so sudo -k launches right as the strip is in place.
        writeDecision("ALLOW")
    }

    @objc private func checkSudoAuthFinished() {
        refreshQueueBadge()
        if let watcher = authWatcher, watcher.shouldCloseNow() {
            terminateCleanly(writeDecisionIfUndecided: nil, exitCode: 0)
        }
    }

    @objc private func stripTimedOut() {
        terminateCleanly(writeDecisionIfUndecided: nil, exitCode: 0)
    }

    // MARK: - IPC & Clean Exit

    private var decisionWritten = false

    private func writeDecision(_ word: String) {
        guard !decisionWritten else { return }
        decisionWritten = true
        writeAtomicDecision(decisionFile, word)
    }

    private func terminateCleanly(writeDecisionIfUndecided: String?, exitCode: Int32) {
        tickTimer?.invalidate()
        jevPollTimer?.invalidate()
        hideTimer?.invalidate()
        stripTimer?.invalidate()
        stripTimeoutTimer?.invalidate()
        if let word = writeDecisionIfUndecided {
            writeDecision(word)
        }
        panel?.orderOut(nil)
        queue?.release()
        exit(exitCode)
    }
}
