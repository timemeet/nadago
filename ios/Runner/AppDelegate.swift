import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private var files: FlutterMethodChannel?
  private var radioBearer: RadioBearerPlugin?
  private var pending: [String] = []
  private var dartReady = false
  private let documentQueue = DispatchQueue(label: "app.nadago.documents", qos: .userInitiated)

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    let messenger = engineBridge.applicationRegistrar.messenger()
    radioBearer = RadioBearerPlugin(messenger: messenger)
    let channel = FlutterMethodChannel(
      name: "app.nadago/files", binaryMessenger: messenger
    )
    files = channel
    channel.setMethodCallHandler { [weak self] call, reply in
      guard let self else { return reply(FlutterMethodNotImplemented) }
      switch call.method {
      case "takeIncoming":
        self.dartReady = true
        let paths = self.pending
        self.pending.removeAll()
        reply(paths)
      case "export":
        self.export(call.arguments, reply: reply)
      case "takeShared":
        let limit = min(ShareInbox.limit, (call.arguments as? Int) ?? 0)
        self.documentQueue.async {
          let paths = (try? ShareInbox.take(upTo: limit, into: Self.importDirectory)) ?? []
          DispatchQueue.main.async { reply(paths) }
        }
      default:
        reply(FlutterMethodNotImplemented)
      }
    }
  }

  func notifySharedFiles() {
    if dartReady { files?.invokeMethod("shareInboxChanged", arguments: nil) }
  }

  func importDocuments(_ urls: [URL]) {
    let urls = urls.filter { $0.isFileURL }.prefix(50)
    guard !urls.isEmpty else { return }
    documentQueue.async { [weak self] in
      let paths = urls.compactMap(Self.stageDocument)
      DispatchQueue.main.async { [weak self] in
        guard let self else { return }
        if self.dartReady, !paths.isEmpty {
          self.files?.invokeMethod("incoming", arguments: paths)
        } else {
          self.pending.append(contentsOf: paths.prefix(max(0, 50 - self.pending.count)))
        }
        if paths.count != urls.count {
          self.files?.invokeMethod("importError", arguments: nil)
        }
      }
    }
  }

  private static var importDirectory: URL {
    FileManager.default.temporaryDirectory.appendingPathComponent("Nadago imports", isDirectory: true)
  }

  private static func stageDocument(_ url: URL) -> String? {
    let directory = importDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    do {
      return try ShareInbox.copyFile(url, into: directory).path
    } catch {
      try? FileManager.default.removeItem(at: directory)
      return nil
    }
  }

  private func export(_ arguments: Any?, reply: FlutterResult) {
    guard let path = (arguments as? [String: Any])?["path"] as? String,
          FileManager.default.fileExists(atPath: path),
          let scene = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene })
            .first(where: { $0.activationState == .foregroundActive }),
          let root = scene.windows.first(where: { $0.isKeyWindow })?.rootViewController else {
      return reply(FlutterError(code: "export", message: "File or window unavailable", details: nil))
    }
    var presenter = root
    while let presented = presenter.presentedViewController { presenter = presented }
    let picker = UIDocumentPickerViewController(forExporting: [URL(fileURLWithPath: path)], asCopy: true)
    presenter.present(picker, animated: true)
    reply(nil)
  }
}
