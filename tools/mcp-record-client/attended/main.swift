// Standalone macOS confirmation UI. No network, shell, credential handling or test mode.
import AppKit
import LocalAuthentication
import Darwin

func deny() -> Never { exit(1) }

func readExactly(_ size: Int) -> Data {
    var bytes = Data()
    while bytes.count < size {
        guard let chunk = try? FileHandle.standardInput.read(upToCount: size - bytes.count),
              !chunk.isEmpty else { deny() }
        bytes.append(chunk)
    }
    return bytes
}

func unlocked() -> Bool {
    guard let session = CGSessionCopyCurrentDictionary() as? [String: Any],
          session[kCGSessionOnConsoleKey as String] as? Bool == true,
          session[kCGSessionLoginDoneKey as String] as? Bool == true,
          session[kCGSessionUserIDKey as String] as? uid_t == getuid() else { return false }
    // macOS omits CGSSessionScreenIsLocked for an unlocked console.
    if let lock = session["CGSSessionScreenIsLocked"] { return lock as? Bool == false }
    return true
}

guard CommandLine.arguments.count == 1, getuid() != 0,
      ProcessInfo.processInfo.environment.keys.allSatisfy({ ["__CF_USER_TEXT_ENCODING"].contains($0) }),
      isatty(STDIN_FILENO) == 0, isatty(STDOUT_FILENO) == 0 else { deny() }
let parent = getppid()
guard parent > 1 else { deny() }
let death = DispatchSource.makeProcessSource(identifier: parent, eventMask: .exit, queue: .global())
death.setEventHandler { deny() }
death.resume()
guard getppid() == parent else { deny() }
DispatchQueue.global().asyncAfter(deadline: .now() + 120) { deny() }
let size = readExactly(4).reduce(0) { $0 * 256 + Int($1) }
guard size > 0, size <= 32768 else { deny() }
let bytes = readExactly(size)
guard try FileHandle.standardInput.read(upToCount: 1) == nil,
      let request = try? Challenge.decode(bytes), unlocked() else { deny() }

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
guard let screen = NSScreen.main else { deny() }
let width = min(920, screen.visibleFrame.width - 100)
guard width >= 520 else { deny() }
let font = NSFont.monospacedSystemFont(ofSize: 13, weight: .regular)
let text = NSTextField(wrappingLabelWithString: request.display)
text.font = font
text.lineBreakMode = .byCharWrapping
text.maximumNumberOfLines = 0
text.preferredMaxLayoutWidth = width
text.isSelectable = false
text.cell?.truncatesLastVisibleLine = false
let height = ceil(text.cell!.cellSize(forBounds: NSRect(x: 0, y: 0, width: width, height: 32768)).height) + 8
guard height + 205 < screen.visibleFrame.height else { deny() }
let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: width + 40, height: height + 144),
                      styleMask: [.titled, .closable], backing: .buffered, defer: false)
window.title = "Confirm one vault reader"
window.sharingType = .none
window.isReleasedWhenClosed = false
text.frame = NSRect(x: 20, y: 124, width: width, height: height)
let instructions = NSTextField(wrappingLabelWithString:
    "Compare every field on the owner approval page. After password and two-factor approval there, type APPROVED here and authenticate on this Mac.")
instructions.frame = NSRect(x: 20, y: 67, width: width, height: 52)
let entry = NSTextField(frame: NSRect(x: 20, y: 25, width: 160, height: 28))
entry.placeholderString = "APPROVED"
let confirm = NSButton(title: "Authenticate", target: nil, action: nil)
confirm.frame = NSRect(x: width - 122, y: 20, width: 150, height: 36)
let cancel = NSButton(title: "Cancel", target: nil, action: nil)
cancel.frame = NSRect(x: width - 246, y: 20, width: 120, height: 36)
cancel.keyEquivalent = "\u{1b}"
for view in [text, instructions, entry, confirm, cancel] { window.contentView!.addSubview(view) }

func visible() -> Bool {
    window.isVisible && window.isKeyWindow && app.isActive && window.occlusionState.contains(.visible) &&
    NSWorkspace.shared.frontmostApplication?.processIdentifier == getpid() &&
    window.screen?.visibleFrame.contains(window.frame) == true &&
    text.visibleRect.contains(text.bounds) && text.stringValue.utf8.elementsEqual(request.display.utf8) &&
    text.cell!.cellSize(forBounds: text.bounds).height <= text.bounds.height
}

final class Controller: NSObject, NSWindowDelegate {
    let challenge: Challenge
    init(_ challenge: Challenge) { self.challenge = challenge }
    var started = false
    func windowWillClose(_ notification: Notification) { deny() }
    @objc func stop() { deny() }
    @objc func approve() {
        guard !started, visible(), unlocked(), getppid() == parent, entry.stringValue == "APPROVED" else { deny() }
        started = true
        confirm.isEnabled = false
        entry.isEnabled = false
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
            context.invalidate()
            deny()
        }
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Confirm the reviewed vault reader on this Mac") { success, _ in
            context.invalidate()
            DispatchQueue.main.async {
                guard let reply = try? self.challenge.reply(visible: text.stringValue, frontmost: visible(),
                    unlocked: unlocked(), authenticated: success, confirmed: entry.stringValue == "APPROVED",
                    parentAlive: getppid() == parent) else { deny() }
                do { try FileHandle.standardOutput.write(contentsOf: reply) } catch { deny() }
                exit(0)
            }
        }
    }
}
let controller = Controller(request)
window.delegate = controller
confirm.target = controller
confirm.action = #selector(Controller.approve)
cancel.target = controller
cancel.action = #selector(Controller.stop)
for event in [NSWorkspace.sessionDidResignActiveNotification, NSWorkspace.screensDidSleepNotification,
              NSWorkspace.willSleepNotification] {
    NSWorkspace.shared.notificationCenter.addObserver(forName: event, object: nil, queue: .main) { _ in deny() }
}
DistributedNotificationCenter.default().addObserver(forName: .init("com.apple.screenIsLocked"), object: nil,
                                                     queue: .main) { _ in deny() }
window.center()
app.activate()
window.makeKeyAndOrderFront(nil)
DispatchQueue.main.async { if !visible() || !unlocked() { deny() } }
app.run()
deny()
