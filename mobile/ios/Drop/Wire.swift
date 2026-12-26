import CryptoKit
import Foundation

enum Config {
  static let site: URL = {
    #if DEBUG
    if let s = ProcessInfo.processInfo.environment["DROP_TEST_SITE"], let u = URL(string: s) { return u }
    #endif
    return URL(string: "https://drop.houseofchirag.com")!
  }()
  static let relay = URL(string: "wss://broker.emqx.io:8084/mqtt")!
}

func b64u(_ d: Data) -> String { d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") }
func unb64u(_ s: String) -> Data? {
  let t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
  return Data(base64Encoded: t + String(repeating: "=", count: (4 - t.count % 4) % 4))
}
func nowMs() -> Double { (Date().timeIntervalSince1970 * 1000).rounded() }

/// One friend we're sharing with, until a set time. The key can only tell them where we are.
struct Share: Codable, Identifiable {
  let sid: String, me: String, to: String, name: String, key: String, until: Double
  var id: String { sid }
  var end: Date { Date(timeIntervalSince1970: until / 1000) }

  /// From the page's link (or our own file): checked, or nil
  func checked() -> Share? {
    func ok(_ s: String, _ n: ClosedRange<Int>) -> Bool { n.contains(s.count) && s.unicodeScalars.allSatisfy { $0.isASCII && (CharacterSet.alphanumerics.contains($0) || $0 == "-" || $0 == "_") } }
    guard ok(sid, 6...24), ok(to, 16...16), ok(me, 16...16), unb64u(key)?.count == 32, until > nowMs(), until <= nowMs() + 8 * 3_600_000 + 60_000 else { return nil }
    let n = String(name.filter { !$0.isNewline }.prefix(40)).trimmingCharacters(in: .whitespacesAndNewlines)
    return Share(sid: sid, me: me, to: to, name: n.isEmpty ? "a friend" : n, key: key, until: until)
  }

  /// The same sealed envelope web/drop.js makes (AES-GCM), marked s: "loc" for the location-only key
  func seal(_ msg: [String: Any]) -> [String: Any]? {
    var m = msg; m["ts"] = nowMs(); m["mid"] = b64u(Data((0..<9).map { _ in UInt8.random(in: 0...255) }))
    guard let k = unb64u(key), let body = try? JSONSerialization.data(withJSONObject: m),
      let box = try? AES.GCM.seal(body, using: SymmetricKey(data: k), authenticating: Data("\(me)>\(to)".utf8)) else { return nil }
    return ["v": 1, "s": "loc", "f": me, "n": b64u(Data(box.nonce)), "c": b64u(box.ciphertext + box.tag)]
  }
}

/// The little of MQTT 3.1.1 over WebSocket this needs: connect, publish (QoS 0), keep-alive, reconnect. Main thread only.
final class Relay {
  private var ws: URLSessionWebSocketTask?, timer: Timer?, lastIn = Date(), wait = 2.0, ended = true
  private(set) var up = false
  var onUp: () -> Void = {}

  func open() {
    ended = false
    guard ws == nil else { return }
    let w = URLSession.shared.webSocketTask(with: Config.relay, protocols: ["mqtt"])
    ws = w; lastIn = Date(); w.resume(); listen(w)
    w.send(.data(packet(0x10, str("MQTT") + Data([4, 2, 0, 60]) + str("pr-drop-app-" + UUID().uuidString.prefix(8).lowercased())))) { [weak self] e in if e != nil { DispatchQueue.main.async { self?.lost(w) } } }
    timer?.invalidate()
    timer = Timer.scheduledTimer(withTimeInterval: 20, repeats: true) { [weak self] _ in
      guard let self, self.ws === w else { return }
      if Date().timeIntervalSince(self.lastIn) > 50 { self.lost(w); return } // gone quiet: a new network, probably
      if self.up { w.send(.data(Data([0xc0, 0]))) { _ in } }
    }
  }
  func close() { ended = true; up = false; timer?.invalidate(); ws?.send(.data(Data([0xe0, 0]))) { _ in }; ws?.cancel(with: .normalClosure, reason: nil); ws = nil }
  func publish(_ topic: String, _ env: [String: Any]) -> Bool {
    guard up, let w = ws, let p = try? JSONSerialization.data(withJSONObject: env) else { return false }
    w.send(.data(packet(0x30, str(topic) + p))) { [weak self] e in if e != nil { DispatchQueue.main.async { self?.lost(w) } } }
    return true
  }
  private func listen(_ w: URLSessionWebSocketTask) {
    w.receive { [weak self] r in DispatchQueue.main.async {
      guard let self, self.ws === w else { return }
      guard case .success(let m) = r else { self.lost(w); return }
      self.lastIn = Date()
      if !self.up, case .data(let d) = m, d.count >= 4, d[d.startIndex] & 0xf0 == 0x20 { // CONNACK
        if d[d.startIndex + 3] != 0 { self.lost(w); return }
        self.up = true; self.wait = 2; self.onUp()
      }
      self.listen(w)
    } }
  }
  private func lost(_ w: URLSessionWebSocketTask) {
    guard ws === w else { return }
    up = false; timer?.invalidate(); w.cancel(); ws = nil
    if ended { return }
    DispatchQueue.main.asyncAfter(deadline: .now() + wait) { [weak self] in if let self, !self.ended { self.open() } }
    wait = min(wait * 2, 20)
  }
  private func str(_ s: String) -> Data { let u = Data(s.utf8); return Data([UInt8(u.count >> 8), UInt8(u.count & 255)]) + u }
  private func packet(_ type: UInt8, _ body: Data) -> Data {
    var out = Data([type]), n = body.count
    repeat { let d = n % 128; n /= 128; out.append(UInt8(n > 0 ? d | 128 : d)) } while n > 0
    return out + body
  }
}
