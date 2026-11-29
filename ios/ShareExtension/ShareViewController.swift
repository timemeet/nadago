import SwiftUI
import UniformTypeIdentifiers

final class ShareViewController: UIViewController {
  override func viewDidLoad() {
    super.viewDidLoad()
    let providers = (extensionContext?.inputItems as? [NSExtensionItem] ?? [])
      .flatMap { $0.attachments ?? [] }
    let screen = ShareScreen(count: providers.count) { [weak self] in
      self?.extensionContext?.completeRequest(returningItems: [])
    } save: {
      try await Self.save(providers)
    }
    let host = UIHostingController(rootView: screen)
    addChild(host)
    host.view.frame = view.bounds
    host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    view.addSubview(host.view)
    host.didMove(toParent: self)
  }

  private static func save(_ providers: [NSItemProvider]) async throws {
    guard !providers.isEmpty, providers.count <= ShareInbox.limit else {
      throw ShareInbox.InboxError.invalidFile
    }
    let batch = try ShareInbox.makeBatch()
    do {
      for (index, provider) in providers.enumerated() {
        let directory = batch.appendingPathComponent(String(format: "%02d", index), isDirectory: true)
        try await copy(provider, into: directory)
      }
      try ShareInbox.commit(batch)
    } catch {
      try? FileManager.default.removeItem(at: batch)
      throw error
    }
  }

  private static func copy(_ provider: NSItemProvider, into directory: URL) async throws {
    let fileURL = UTType.fileURL.identifier
    if provider.hasItemConformingToTypeIdentifier(fileURL) {
      try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
        provider.loadItem(forTypeIdentifier: fileURL, options: nil) { item, error in
          do {
            if let error { throw error }
            let url = (item as? URL) ?? (item as? Data).flatMap { URL(dataRepresentation: $0, relativeTo: nil) }
            guard let url else { throw ShareInbox.InboxError.invalidFile }
            _ = try ShareInbox.copyFile(url, into: directory)
            continuation.resume()
          } catch {
            continuation.resume(throwing: error)
          }
        }
      }
      return
    }

    guard let identifier = provider.registeredTypeIdentifiers.first(where: {
      guard let type = UTType($0) else { return false }
      return type.conforms(to: .data) && !type.conforms(to: .url)
    }) else { throw ShareInbox.InboxError.invalidFile }

    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
      provider.loadFileRepresentation(forTypeIdentifier: identifier) { source, error in
        do {
          if let error { throw error }
          guard let source else { throw ShareInbox.InboxError.invalidFile }
          // The provider may delete this file when its callback returns.
          _ = try ShareInbox.copyFile(source, into: directory)
          continuation.resume()
        } catch {
          continuation.resume(throwing: error)
        }
      }
    }
  }
}

private struct ShareScreen: View {
  let count: Int
  let close: () -> Void
  let save: () async throws -> Void
  @State private var waiting = false
  @State private var saved = false
  @State private var error = false

  var body: some View {
    NavigationView {
      VStack(spacing: 16) {
        if saved {
          Label("文件已准备好", systemImage: "checkmark.circle")
          Text("打开 Nadago，选择要发送到的设备。").foregroundStyle(.secondary)
        } else if waiting {
          ProgressView("正在准备文件")
        } else if error {
          Text("无法读取这批文件，或当前构建缺少共享容器。")
            .foregroundStyle(.secondary)
        } else {
          Label("\(count) 个文件", systemImage: "doc.on.doc")
        }
      }
      .padding(24)
      .navigationTitle("Nadago")
      .navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .cancellationAction) {
          if !saved { Button("取消", action: close).disabled(waiting) }
        }
        ToolbarItem(placement: .confirmationAction) {
          if saved {
            Button("完成", action: close)
          } else {
            Button("准备发送") {
              waiting = true
              error = false
              Task { @MainActor in
                do { try await save(); saved = true } catch { self.error = true }
                waiting = false
              }
            }
            .disabled(waiting || count == 0 || count > ShareInbox.limit)
          }
        }
      }
    }
    .navigationViewStyle(.stack)
  }
}
