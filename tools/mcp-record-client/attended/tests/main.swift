// Compile only with Policy.swift, never with the AppKit entry point.
import Foundation
import CryptoKit

let nonce = String(repeating: "1", count: 64)
let raw = "{\"nonce\":\"\(nonce)\",\"display\":\"Reader DID: synthetic\\nJKT: abcd efgh\"}"
let request = try Challenge.decode(Data(raw.utf8))
let text = "Reader DID: synthetic\nJKT: abcd efgh"
precondition(request.display == text)
for modified in [
    raw + "\n", raw + raw, raw.replacingOccurrences(of: nonce, with: "short"),
    raw.replacingOccurrences(of: "abcd", with: String(repeating: "X", count: 16385)),
    raw.replacingOccurrences(of: "abcd", with: "\\t"),
    raw.replacingOccurrences(of: "{", with: "{\"approve\":true,"),
] {
    precondition((try? Challenge.decode(Data(modified.utf8))) == nil)
}
func result(_ visible: String = text, foreground: Bool = true, unlocked: Bool = true,
            auth: Bool = true, clicked: Bool = true, alive: Bool = true) -> Data? {
    try? request.reply(visible: visible, frontmost: foreground, unlocked: unlocked,
                       authenticated: auth, confirmed: clicked, parentAlive: alive)
}
precondition(result(text + "extra") == nil)
precondition(result(String(text.dropLast())) == nil)
precondition(result(foreground: false) == nil)
precondition(result(unlocked: false) == nil)
precondition(result(auth: false) == nil)
precondition(result(clicked: false) == nil)
precondition(result(alive: false) == nil)
let frame = result()!
let length = frame.prefix(4).reduce(0) { $0 * 256 + Int($1) }
precondition(length == frame.count - 4 && length <= 256)
let digest = SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
let expected = "{\"decision\":\"approve\",\"digest\":\"\(digest)\",\"nonce\":\"\(nonce)\"}"
precondition(frame.dropFirst(4) == Data(expected.utf8))
print("Synthetic policy tests passed (no AppKit or LocalAuthentication).")
