import Foundation
import CryptoKit

struct Challenge: Codable {
    let nonce: String
    let display: String

    static func decode(_ bytes: Data) throws -> Challenge {
        guard bytes.count <= 32768 else { throw Refusal.denied }
        let request = try JSONDecoder().decode(Self.self, from: bytes)
        let display = request.display.utf8
        guard request.nonce.utf8.count == 64,
              request.nonce.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              !display.isEmpty, display.count <= 16384,
              display.allSatisfy({ $0 == 10 || (32...126).contains($0) }) else { throw Refusal.denied }
        // Require the launcher's exact encoding, including one occurrence of each key.
        let escaped = request.display.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"").replacingOccurrences(of: "\n", with: "\\n")
        let canonical = "{\"nonce\":\"\(request.nonce)\",\"display\":\"\(escaped)\"}"
        guard bytes == Data(canonical.utf8) else { throw Refusal.denied }
        return request
    }

    func reply(visible: String, frontmost: Bool, unlocked: Bool, authenticated: Bool,
               confirmed: Bool, parentAlive: Bool) throws -> Data {
        guard frontmost, unlocked, authenticated, confirmed, parentAlive,
              visible.utf8.elementsEqual(display.utf8) else { throw Refusal.denied }
        let digest = SHA256.hash(data: Data(visible.utf8)).map { String(format: "%02x", $0) }.joined()
        let body = try JSONSerialization.data(withJSONObject: [
            "decision": "approve", "digest": digest, "nonce": nonce
        ], options: [.sortedKeys])
        guard body.count <= 256 else { throw Refusal.denied }
        var length = UInt32(body.count).bigEndian
        return withUnsafeBytes(of: &length) { Data($0) } + body
    }
}

enum Refusal: Error { case denied }
