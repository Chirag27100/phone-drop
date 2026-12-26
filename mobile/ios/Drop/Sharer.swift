import CoreLocation
import UIKit

/// Sends our position to the friends we chose, with Drop closed, until the time is up or Stop is tapped.
/// iOS shows its own location indicator the whole time. The rules match LOC in web/drop.js.
final class Sharer: NSObject, ObservableObject, CLLocationManagerDelegate {
  static let shared = Sharer()
  @Published private(set) var shares: [Share] = []
  @Published var asked: [Share] = []
  @Published private(set) var problem: String?

  private struct Sent { var loc: CLLocation?, at = Date.distantPast, note = Date.distantPast }
  private var sent: [String: Sent] = [:]
  private let lm = CLLocationManager(), relay = Relay()
  private var fix: CLLocation?, timer: Timer?
  private let file = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("shares.json")

  override init() {
    super.init()
    lm.delegate = self
    lm.desiredAccuracy = kCLLocationAccuracyBest
    lm.distanceFilter = kCLDistanceFilterNone
    lm.activityType = .other
    lm.pausesLocationUpdatesAutomatically = false // iOS wouldn't start them again by itself
    lm.allowsBackgroundLocationUpdates = true
    lm.showsBackgroundLocationIndicator = true
    relay.onUp = { [weak self] in guard let self else { return }; self.shares.forEach { self.send($0) } }
    if let d = try? Data(contentsOf: file), let a = try? JSONDecoder().decode([Share].self, from: d) { shares = a.compactMap { $0.checked() } }
    if !shares.isEmpty { run() }
    #if DEBUG // the automated test can't tap: only in test builds, never in one people install
    if let l = ProcessInfo.processInfo.environment["DROP_TEST_LINK"], let u = URL(string: l) { DispatchQueue.main.async { self.open(u); self.start(self.asked) } }
    #endif
  }

  /// "start" and "stop" from the page: houseofchirag-drop://loc?d=...
  func open(_ url: URL) {
    struct Link: Decodable { let v: Int, a: String; let me: String?, sids: [String]?, shares: [Item]? }
    struct Item: Decodable { let sid: String, to: String, name: String?, key: String, until: Double }
    guard url.host == "loc", let d = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first(where: { $0.name == "d" })?.value,
      d.count < 20_000, let data = unb64u(d), let l = try? JSONDecoder().decode(Link.self, from: data), l.v == 1 else { return }
    if l.a == "stop" { stop(l.sids ?? []) } // (a share's id is only known to our page and the friend)
    if l.a == "start" { asked = (l.shares ?? []).prefix(20).compactMap { Share(sid: $0.sid, me: l.me ?? "", to: $0.to, name: $0.name ?? "", key: $0.key, until: $0.until).checked() } }
  }

  func start(_ new: [Share]) {
    asked = []
    for s in new { shares.removeAll { $0.to == s.to && $0.me == s.me }; shares.append(s); sent[s.sid] = nil }
    keep()
    if !shares.isEmpty { run() }
  }

  func stop(_ sids: [String]) { shares.filter { sids.contains($0.sid) }.forEach(end) }

  private func run() {
    problem = nil
    if lm.authorizationStatus == .notDetermined { lm.requestWhenInUseAuthorization() } // locationManagerDidChangeAuthorization carries on
    relay.open(); lm.startUpdatingLocation()
    timer?.invalidate()
    timer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in self?.tick() }
  }

  private func tick() {
    shares.filter { $0.until <= nowMs() }.forEach(end)
    for s in shares where Date().timeIntervalSince(sent[s.sid]?.at ?? .distantPast) >= 20 { send(s) }
  }

  func locationManagerDidChangeAuthorization(_ m: CLLocationManager) {
    if m.authorizationStatus == .denied || m.authorizationStatus == .restricted, !shares.isEmpty {
      problem = "Drop needs your location to share it. Allow it in Settings > Drop."; shares.forEach(end)
    } else if !shares.isEmpty { m.startUpdatingLocation() }
  }
  func locationManager(_ m: CLLocationManager, didFailWithError e: Error) {} // no position yet: it keeps trying
  func locationManager(_ m: CLLocationManager, didUpdateLocations l: [CLLocation]) {
    guard let f = l.last, f.horizontalAccuracy >= 0 else { return }
    fix = f
    shares.filter { due($0, f) }.forEach(send)
    if shares.contains(where: { $0.until <= nowMs() }) { tick() }
  }

  private func due(_ s: Share, _ f: CLLocation) -> Bool {
    guard let o = sent[s.sid], let last = o.loc else { return true }
    let gap = Date().timeIntervalSince(o.at)
    if gap >= 20 { return true }
    if gap < 2.7 { return false }
    return f.distance(from: last) >= max(8, min(f.horizontalAccuracy, 60)) || f.horizontalAccuracy < last.horizontalAccuracy / 2
  }

  private func place(_ s: Share) -> [String: Any] {
    var o: [String: Any] = ["sid": s.sid, "until": s.until]
    if let f = fix {
      o["lat"] = (f.coordinate.latitude * 1e6).rounded() / 1e6; o["lon"] = (f.coordinate.longitude * 1e6).rounded() / 1e6
      o["acc"] = min(f.horizontalAccuracy, 1e5).rounded(); o["at"] = min((f.timestamp.timeIntervalSince1970 * 1000).rounded(), nowMs())
    }
    return o
  }

  private func send(_ s: Share) {
    guard let f = fix else { return }
    var o = sent[s.sid] ?? Sent()
    if let env = s.seal(place(s).merging(["t": "loc"]) { $1 }), relay.publish("pr-drop/v1/\(s.to)", env) { o.loc = f; o.at = Date() }
    if Date().timeIntervalSince(o.note) >= 120 { o.note = Date(); post(s, ["t": "locnote", "loc": place(s)], 1) } // for when their Drop is closed
    sent[s.sid] = o
  }

  private func post(_ s: Share, _ msg: [String: Any], _ tries: Int, _ done: @escaping () -> Void = {}) {
    guard let env = s.seal(msg) else { done(); return }
    var r = URLRequest(url: Config.site.appendingPathComponent("api/mailbox")); r.httpMethod = "POST"; r.timeoutInterval = 20
    r.setValue("application/json", forHTTPHeaderField: "content-type")
    r.httpBody = try? JSONSerialization.data(withJSONObject: ["to": s.to, "from": s.me, "slot": "loc", "env": env])
    URLSession.shared.dataTask(with: r) { [weak self] _, res, _ in DispatchQueue.main.async {
      if (res as? HTTPURLResponse)?.statusCode == 200 || tries <= 1 { done(); return }
      DispatchQueue.main.asyncAfter(deadline: .now() + 3) { self?.post(s, msg, tries - 1, done) }
    } }.resume()
  }

  private func end(_ s: Share) {
    shares.removeAll { $0.sid == s.sid }; sent[s.sid] = nil; keep()
    var task = UIBackgroundTaskIdentifier.invalid // time to say goodbye, even in the background
    let finish = { [weak self] in
      if task != .invalid { UIApplication.shared.endBackgroundTask(task); task = .invalid }
      if let self, self.shares.isEmpty { self.relay.close() }
    }
    task = UIApplication.shared.beginBackgroundTask(expirationHandler: finish)
    if shares.isEmpty { lm.stopUpdatingLocation(); fix = nil; timer?.invalidate() }
    let g = DispatchGroup()
    g.enter(); bye(s, 6) { g.leave() }
    g.enter(); post(s, ["t": "locnote", "loc": NSNull()], 5) { g.leave() }
    g.notify(queue: .main, execute: finish)
  }
  private func bye(_ s: Share, _ tries: Int, _ done: @escaping () -> Void) {
    if let env = s.seal(["t": "locStop", "sid": s.sid]), relay.publish("pr-drop/v1/\(s.to)", env) { DispatchQueue.main.asyncAfter(deadline: .now() + 1, execute: done); return }
    if tries <= 1 { done(); return }
    DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in self?.bye(s, tries - 1, done) }
  }

  private func keep() {
    try? FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
    try? JSONEncoder().encode(shares).write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    var u = file, v = URLResourceValues(); v.isExcludedFromBackup = true; try? u.setResourceValues(v)
  }
}
