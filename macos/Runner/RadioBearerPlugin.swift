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
    default:
      reply(FlutterMethodNotImplemented)
    }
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
        DispatchQueue.main.async {
          plugin.channel.invokeMethod("onAwdlPeer", arguments: [
            "name": name,
            "host": host,
            "port": port,
            "interfaceIndex": Int(resolvedIf),
            "added": true,
          ])
        }
      },
      context
    )
    if err == kDNSServiceErr_NoError, let resolveRef = ref {
      DispatchQueue.global(qos: .utility).async {
        DNSServiceProcessResult(resolveRef)
      }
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
