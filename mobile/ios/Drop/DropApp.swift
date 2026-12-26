import SwiftUI

@main struct DropApp: App {
  @StateObject private var sharer = Sharer.shared
  var body: some Scene {
    WindowGroup { Home().environmentObject(sharer).preferredColorScheme(.dark).onOpenURL { sharer.open($0) } }
  }
}

struct Home: View {
  @EnvironmentObject var sharer: Sharer
  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text("Drop").font(.largeTitle.bold())
      if let p = sharer.problem { Text(p).foregroundStyle(.orange) }
      if sharer.shares.isEmpty {
        Text("Nobody can see your location.").font(.headline)
        Text("In Drop, open a friend and tap Share my location. It comes here, and keeps going when Drop is closed or your iPhone is locked.").foregroundStyle(.secondary)
      }
      ForEach(sharer.shares) { s in
        HStack {
          VStack(alignment: .leading) {
            Text("\(s.name) can see your location").font(.headline)
            Text("Until \(s.end.formatted(date: .omitted, time: .shortened))").foregroundStyle(.secondary)
          }
          Spacer()
          Button("Stop") { sharer.stop([s.sid]) }.buttonStyle(.borderedProminent)
        }.padding().background(.quaternary, in: RoundedRectangle(cornerRadius: 18))
      }
      Spacer()
      Link("Open Drop", destination: Config.site).buttonStyle(.bordered)
    }
    .padding(20).frame(maxWidth: .infinity, alignment: .leading)
    // Any website or app could open our link, so every start is confirmed here first
    .alert("Share your live location?", isPresented: Binding(get: { !sharer.asked.isEmpty }, set: { if !$0 { sharer.asked = [] } })) {
      Button("Share") { sharer.start(sharer.asked) }
      Button("Don\u{2019}t share", role: .cancel) { sharer.asked = [] }
    } message: {
      Text("Show \(sharer.asked.map { "\u{201C}\($0.name)\u{201D}" }.joined(separator: ", ")) where you are until \((sharer.asked.map(\.end).max() ?? Date()).formatted(date: .omitted, time: .shortened)), even with Drop closed.\n\nOnly say yes if you just tapped this in Drop yourself.")
    }
  }
}
