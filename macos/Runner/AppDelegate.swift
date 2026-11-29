import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
  var incomingPaths: [String] = []
  var fileChannel: FlutterMethodChannel?
  var flutterReady = false

  override func application(_ application: NSApplication, open urls: [URL]) {
    let files = urls.filter { $0.isFileURL }.map(\.path)
    if flutterReady {
      fileChannel?.invokeMethod("incoming", arguments: files)
    } else {
      incomingPaths.append(contentsOf: files)
    }
  }

  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    true
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    true
  }
}
