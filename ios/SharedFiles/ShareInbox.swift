import Foundation

/// The extension commits a whole batch with one rename. The app reads only
/// committed batches and moves completed imports into its own cache.
enum ShareInbox {
  static let group = "group.app.nadago.nadago"
  static let limit = 50
  private static let lifetime: TimeInterval = 24 * 60 * 60

  enum InboxError: Error {
    case unavailable
    case invalidFile
  }

  private static func root() throws -> URL {
    guard let container = FileManager.default.containerURL(
      forSecurityApplicationGroupIdentifier: group
    ) else { throw InboxError.unavailable }
    let inbox = container.appendingPathComponent("Incoming shares", isDirectory: true)
    try FileManager.default.createDirectory(at: inbox, withIntermediateDirectories: true)
    return inbox
  }

  static func makeBatch() throws -> URL {
    let directory = try root().appendingPathComponent(UUID().uuidString + ".staging", isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    return directory
  }

  static func commit(_ directory: URL) throws {
    try FileManager.default.moveItem(
      at: directory, to: directory.deletingPathExtension().appendingPathExtension("ready")
    )
  }

  static func copyFile(_ source: URL, into directory: URL) throws -> URL {
    guard source.isFileURL else { throw InboxError.invalidFile }
    let scoped = source.startAccessingSecurityScopedResource()
    defer { if scoped { source.stopAccessingSecurityScopedResource() } }
    var outcome: Result<URL, Error> = .failure(InboxError.invalidFile)
    var coordinationError: NSError?
    NSFileCoordinator().coordinate(readingItemAt: source, options: [], error: &coordinationError) { source in
      outcome = Result {
        let values = try source.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        guard values.isRegularFile == true, values.isSymbolicLink != true,
              !source.lastPathComponent.isEmpty else { throw InboxError.invalidFile }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let destination = directory.appendingPathComponent(source.lastPathComponent, isDirectory: false)
        try FileManager.default.copyItem(at: source, to: destination)
        return destination
      }
    }
    if let coordinationError { throw coordinationError }
    return try outcome.get()
  }

  static func take(upTo limit: Int, into destination: URL) throws -> [String] {
    guard limit > 0 else { return [] }
    let manager = FileManager.default
    let batches = try manager.contentsOfDirectory(
      at: root(), includingPropertiesForKeys: [.creationDateKey], options: .skipsHiddenFiles
    )
    let now = Date()
    let ordered = batches.map {
      ($0, (try? $0.resourceValues(forKeys: [.creationDateKey]).creationDate) ?? now)
    }.sorted { $0.1 < $1.1 }
    var imported: [String] = []
    for (directory, created) in ordered {
      if now.timeIntervalSince(created) > lifetime,
         ["staging", "ready"].contains(directory.pathExtension) {
        try? manager.removeItem(at: directory)
        continue
      }
      guard directory.pathExtension == "ready", imported.count < limit else { continue }
      let entries = try manager.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        .sorted { $0.lastPathComponent < $1.lastPathComponent }
      for entry in entries.prefix(limit - imported.count) {
        guard let file = try manager.contentsOfDirectory(
          at: entry, includingPropertiesForKeys: [.isRegularFileKey]
        ).first else { continue }
        let target = destination.appendingPathComponent(UUID().uuidString, isDirectory: true)
        if let copy = try? copyFile(file, into: target) {
          do {
            try manager.removeItem(at: entry)
            imported.append(copy.path)
          } catch {
            try? manager.removeItem(at: target)
          }
        }
      }
      if (try? manager.contentsOfDirectory(atPath: directory.path).isEmpty) == true {
        try? manager.removeItem(at: directory)
      }
    }
    return imported
  }
}
