import Cocoa
import FlutterMacOS

class MainFlutterWindow: NSWindow {
  private var radioBearer: RadioBearerPlugin?

  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = frame
    contentViewController = flutterViewController
    setFrame(windowFrame, display: true)
    minSize = NSSize(width: 420, height: 500)
    RegisterGeneratedPlugins(registry: flutterViewController)

    let messenger = flutterViewController.engine.binaryMessenger
    radioBearer = RadioBearerPlugin(messenger: messenger)
    let channel = FlutterMethodChannel(name: "app.nadago/files", binaryMessenger: messenger)
    let delegate = NSApplication.shared.delegate as? AppDelegate
    delegate?.fileChannel = channel
    channel.setMethodCallHandler { [weak delegate] call, reply in
      switch call.method {
      case "takeIncoming":
        delegate?.flutterReady = true
        let paths = delegate?.incomingPaths ?? []
        delegate?.incomingPaths.removeAll()
        reply(paths)
      case "export":
        guard let arguments = call.arguments as? [String: String], let path = arguments["path"] else {
          reply(FlutterError(code: "export", message: "Missing file", details: nil))
          return
        }
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
        reply(nil)
      default:
        reply(FlutterMethodNotImplemented)
      }
    }
    super.awakeFromNib()
  }
}
