import Cocoa
import CoreBluetooth
import Darwin
import dnssd
import FlutterMacOS

/// Native macOS radio bearer plugin for `app.nadago/bearer`.
/// Probes live `awdl0` interface (`if_nametoindex("awdl0")`), runs real `DNSServiceBrowse`
/// with `kDNSServiceFlagsIncludeAWDL` for `_airdrop._tcp`, BLE scanning, and system AirDrop baseline.
final class RadioBearerPlugin: NSObject, CBCentralManagerDelegate {
  static let channelName = "app.nadago/bearer"

  private let channel: FlutterMethodChannel
  private var central: CBCentralManager?
  private var awdlBrowseRef: DNSServiceRef?
  private var awdlSource: DispatchSourceRead?

  init(messenger: FlutterBinaryMessenger) {
    self.channel = FlutterMethodChannel(name: Self.channelName, binaryMessenger: messenger)
    super.init()
    channel.setMethodCallHandler { [weak self] call, reply in
      self?.handle(call, reply: reply)
    }
  }

  deinit {
    stopAwdlBrowse()
  }

  private func handle(_ call: FlutterMethodCall, reply: @escaping FlutterResult) {
    switch call.method {
    case "getCapabilities":
      let osMajor = ProcessInfo.processInfo.operatingSystemVersion.majorVersion
      let hasAwdl = if_nametoindex("awdl0") != 0
      reply([
        "platform": "mac_os",
        "osMajorVersion": osMajor,
        "hasBle": true,
        "hasMulticastEntitlement": true,
        "hasWifiAware": false,
        "hasWifiDirectGo": false,
        "hasHotspotJoinApi": false,
        "hasNativeAwdl": hasAwdl,
        "hasNl80211RawAwdl": false,
        "hasSystemQuickShareAirDropBridge": false,
      ])
    case "probeAwdlInterface":
      let idx = if_nametoindex("awdl0")
      reply(["available": idx != 0, "interfaceIndex": Int(idx)])
    case "startAwdlBrowse":
      reply(startAwdlBrowse())
    case "stopAwdlBrowse":
      stopAwdlBrowse()
      reply(true)
    case "openSystemAirDrop":
      if let paths = (call.arguments as? [String: Any])?["paths"] as? [String],
         let service = NSSharingService(named: .sendViaAirDrop) {
        let urls = paths.map { URL(fileURLWithPath: $0) }
        service.perform(withItems: urls)
        reply(true)
      } else {
        reply(false)
      }
    case "startBleScan":
      if central == nil {
        central = CBCentralManager(delegate: self, queue: .main)
      }
      reply(true)
    case "stopBleScan":
      central?.stopScan()
      reply(true)
    case "getAvailableDiskBytes":
      let path = (call.arguments as? [String: Any])?["path"] as? String
      reply(availableDiskBytes(path: path))
    default:
      reply(FlutterMethodNotImplemented)
    }
  }

  private func availableDiskBytes(path: String?) -> Int64? {
    let target = (path?.isEmpty == false ? path! : NSHomeDirectory())
    let url = URL(fileURLWithPath: target)
    guard let values = try? url.resourceValues(forKeys: [.volumeAvailableCapacityKey]),
          let cap = values.volumeAvailableCapacity else {
      return nil
    }
    return Int64(cap)
  }

  private func startAwdlBrowse() -> Bool {
    if awdlBrowseRef != nil { return true }
    let awdlIndex = if_nametoindex("awdl0")
    guard awdlIndex != 0 else { return false }

    var ref: DNSServiceRef?
    let context = Unmanaged.passUnretained(self).toOpaque()
    let err = DNSServiceBrowse(
      &ref,
      DNSServiceFlags(kDNSServiceFlagsIncludeAWDL),
      0,
      "_airdrop._tcp",
      "local.",
      { _, flags, interfaceIndex, errorCode, serviceName, _, _, ctx in
        guard errorCode == kDNSServiceErr_NoError,
              let ctx,
              let serviceName else { return }
        let plugin = Unmanaged<RadioBearerPlugin>.fromOpaque(ctx).takeUnretainedValue()
        let name = String(cString: serviceName)
        let added = (flags & DNSServiceFlags(kDNSServiceFlagsAdd)) != 0
        if added {
          plugin.resolveAwdlPeer(serviceName: name, interfaceIndex: interfaceIndex)
        } else {
          DispatchQueue.main.async {
            plugin.channel.invokeMethod("onAwdlPeer", arguments: [
              "name": name,
              "interfaceIndex": Int(interfaceIndex),
              "added": false,
            ])
          }
        }
      },
      context
    )
    guard err == kDNSServiceErr_NoError, let activeRef = ref else { return false }
    awdlBrowseRef = activeRef
    let fd = DNSServiceRefSockFD(activeRef)
    let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .global(qos: .utility))
    source.setEventHandler { [weak self] in
      if let ref = self?.awdlBrowseRef {
        DNSServiceProcessResult(ref)
      }
    }
    source.resume()
    awdlSource = source
    return true
  }

  private final class AwdlAddrContext {
    weak var plugin: RadioBearerPlugin?
    let name: String
    let host: String
    let port: Int
    let interfaceIndex: UInt32
    var emitted = false

    init(plugin: RadioBearerPlugin, name: String, host: String, port: Int, interfaceIndex: UInt32) {
      self.plugin = plugin
      self.name = name
      self.host = host
      self.port = port
      self.interfaceIndex = interfaceIndex
    }
  }

  private func resolveAwdlPeer(serviceName: String, interfaceIndex: UInt32) {
    var ref: DNSServiceRef?
    let context = Unmanaged.passUnretained(self).toOpaque()
    let err = DNSServiceResolve(
      &ref,
      DNSServiceFlags(kDNSServiceFlagsIncludeAWDL),
      interfaceIndex,
      serviceName,
      "_airdrop._tcp",
      "local.",
      { sdRef, _, resolvedIf, errorCode, fullname, hosttarget, portBigEndian, _, _, ctx in
        defer {
          if let sdRef { DNSServiceRefDeallocate(sdRef) }
        }
        guard errorCode == kDNSServiceErr_NoError,
              let ctx,
              let hosttarget else { return }
        let plugin = Unmanaged<RadioBearerPlugin>.fromOpaque(ctx).takeUnretainedValue()
        let host = String(cString: hosttarget)
        let name = fullname.map { String(cString: $0) } ?? host
        let port = Int(UInt16(bigEndian: portBigEndian))
        plugin.resolveAwdlAddress(name: name, host: host, port: port, interfaceIndex: resolvedIf)
      },
      context
    )
    if err == kDNSServiceErr_NoError, let resolveRef = ref {
      DispatchQueue.global(qos: .utility).async {
        DNSServiceProcessResult(resolveRef)
      }
    }
  }

  private func resolveAwdlAddress(name: String, host: String, port: Int, interfaceIndex: UInt32) {
    var addrRef: DNSServiceRef?
    let addrCtx = AwdlAddrContext(
      plugin: self,
      name: name,
      host: host,
      port: port,
      interfaceIndex: interfaceIndex
    )
    let rawCtx = Unmanaged.passRetained(addrCtx).toOpaque()
    let err = DNSServiceGetAddrInfo(
      &addrRef,
      DNSServiceFlags(kDNSServiceFlagsIncludeAWDL),
      interfaceIndex,
      DNSServiceProtocol(kDNSServiceProtocol_IPv6 | kDNSServiceProtocol_IPv4),
      host,
      { _, flags, resolvedIf, errorCode, _, address, _, ctx in
        guard let ctx else { return }
        let holder = Unmanaged<AwdlAddrContext>.fromOpaque(ctx).takeUnretainedValue()
        if holder.emitted { return }
        guard errorCode == kDNSServiceErr_NoError,
              (flags & DNSServiceFlags(kDNSServiceFlagsAdd)) != 0,
              let address,
              let ip = RadioBearerPlugin.formatSockaddr(address) else {
          return
        }
        // Skip our own local awdl0 link-local address so the Mac does not list itself as a peer.
        if RadioBearerPlugin.localAwdlAddresses().contains(ip) {
          holder.emitted = true
          return
        }
        holder.emitted = true
        let plugin = holder.plugin
        let peerName = holder.name
        let peerHost = holder.host
        let peerPort = holder.port
        let ifIndex = Int(resolvedIf != 0 ? resolvedIf : holder.interfaceIndex)
        DispatchQueue.main.async {
          plugin?.channel.invokeMethod("onAwdlPeer", arguments: [
            "name": peerName,
            "host": peerHost,
            "ip": ip,
            "port": peerPort,
            "interfaceIndex": ifIndex,
            "added": true,
          ])
        }
      },
      rawCtx
    )
    guard err == kDNSServiceErr_NoError, let activeAddrRef = addrRef else {
      Unmanaged<AwdlAddrContext>.fromOpaque(rawCtx).release()
      DispatchQueue.main.async { [weak self] in
        self?.channel.invokeMethod("onAwdlPeer", arguments: [
          "name": name,
          "host": host,
          "port": port,
          "interfaceIndex": Int(interfaceIndex),
          "added": true,
        ])
      }
      return
    }
    DispatchQueue.global(qos: .utility).async { [weak self] in
      DNSServiceProcessResult(activeAddrRef)
      DNSServiceRefDeallocate(activeAddrRef)
      let holder = Unmanaged<AwdlAddrContext>.fromOpaque(rawCtx).takeRetainedValue()
      if !holder.emitted {
        DispatchQueue.main.async {
          self?.channel.invokeMethod("onAwdlPeer", arguments: [
            "name": holder.name,
            "host": holder.host,
            "port": holder.port,
            "interfaceIndex": Int(holder.interfaceIndex),
            "added": true,
          ])
        }
      }
    }
  }

  private static func localAwdlAddresses() -> Set<String> {
    var result = Set<String>()
    var ifaddr: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return result }
    defer { freeifaddrs(first) }
    var cursor: UnsafeMutablePointer<ifaddrs>? = first
    while let current = cursor {
      let name = String(cString: current.pointee.ifa_name)
      if name == "awdl0", let sa = current.pointee.ifa_addr, let ip = formatSockaddr(sa) {
        result.insert(ip)
      }
      cursor = current.pointee.ifa_next
    }
    return result
  }

  private static func formatSockaddr(_ sa: UnsafePointer<sockaddr>) -> String? {
    var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
    switch Int32(sa.pointee.sa_family) {
    case AF_INET6:
      var addr = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
      guard inet_ntop(AF_INET6, &addr, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil else {
        return nil
      }
      return String(cString: buffer)
    case AF_INET:
      var addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
      guard inet_ntop(AF_INET, &addr, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil else {
        return nil
      }
      return String(cString: buffer)
    default:
      return nil
    }
  }

  private func stopAwdlBrowse() {
    awdlSource?.cancel()
    awdlSource = nil
    if let ref = awdlBrowseRef {
      DNSServiceRefDeallocate(ref)
      awdlBrowseRef = nil
    }
  }

  func centralManagerDidUpdateState(_ central: CBCentralManager) {
    if central.state == .poweredOn {
      central.scanForPeripherals(withServices: nil, options: nil)
    }
  }
}
