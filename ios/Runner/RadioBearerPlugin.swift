import CoreBluetooth
import Flutter
import Foundation
import NetworkExtension
#if canImport(WiFiAware)
import WiFiAware
#endif

/// Native iOS radio bearer plugin for `app.nadago/bearer`.
/// Provides:
/// - Runtime capability probing (BLE, NEHotspotConfiguration, iOS 26+ WiFiAware, AWDL)
/// - BLE peripheral/central discovery & IP/SoftAP bootstrap without multicast entitlement
/// - `NEHotspotConfigurationManager` one-shot SoftAP join (`joinOnce = true`) for HarmonyOS / MTA / Quick Share
final class RadioBearerPlugin: NSObject, CBCentralManagerDelegate, CBPeripheralManagerDelegate {
  static let channelName = "app.nadago/bearer"

  static let nadagoServiceUUID = CBUUID(string: "FDCE")
  static let mtaServiceUUID = CBUUID(string: "3331")
  static let quickShareServiceUUID = CBUUID(string: "FEF3")

  private let channel: FlutterMethodChannel
  private var central: CBCentralManager?
  private var peripheral: CBPeripheralManager?
  private var pendingAdvertisement: [String: Any]?
  private var activeHotspotSsid: String?

  init(messenger: FlutterBinaryMessenger) {
    self.channel = FlutterMethodChannel(name: Self.channelName, binaryMessenger: messenger)
    super.init()
    channel.setMethodCallHandler { [weak self] call, reply in
      self?.handle(call, reply: reply)
    }
  }

  private func handle(_ call: FlutterMethodCall, reply: @escaping FlutterResult) {
    switch call.method {
    case "getCapabilities":
      reply(probeCapabilities())
    case "startBleScan":
      startBleScan()
      reply(true)
    case "stopBleScan":
      central?.stopScan()
      reply(true)
    case "startBleAdvertise":
      let args = call.arguments as? [String: Any]
      let name = (args?["name"] as? String) ?? "Nadago"
      startBleAdvertise(localName: name)
      reply(true)
    case "stopBleAdvertise":
      peripheral?.stopAdvertising()
      pendingAdvertisement = nil
      reply(true)
    case "joinTemporaryHotspot":
      guard let args = call.arguments as? [String: Any],
            let ssid = args["ssid"] as? String,
            let passphrase = args["passphrase"] as? String else {
        reply(FlutterError(code: "invalid_args", message: "Missing ssid/passphrase", details: nil))
        return
      }
      let joinOnce = (args["joinOnce"] as? Bool) ?? true
      joinHotspot(ssid: ssid, passphrase: passphrase, joinOnce: joinOnce, reply: reply)
    case "leaveTemporaryHotspot":
      if let ssid = activeHotspotSsid {
        NEHotspotConfigurationManager.shared.removeConfiguration(forSSID: ssid)
        activeHotspotSsid = nil
      }
      reply(true)
    case "probeWifiAware":
      reply(probeWifiAwareAvailability())
    case "startWifiAwareSession":
      reply(probeWifiAwareAvailability())
    case "stopWifiAwareSession":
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
    if let values = try? url.resourceValues(forKeys: [
      .volumeAvailableCapacityForImportantUsageKey,
      .volumeAvailableCapacityKey,
    ]) {
      if let important = values.volumeAvailableCapacityForImportantUsage {
        return important
      }
      if let standard = values.volumeAvailableCapacity {
        return Int64(standard)
      }
    }
    return nil
  }

  private func probeCapabilities() -> [String: Any] {
    let osMajor = ProcessInfo.processInfo.operatingSystemVersion.majorVersion
    return [
      "platform": "ios",
      "osMajorVersion": osMajor,
      "hasBle": true,
      "hasMulticastEntitlement": false,
      "hasWifiAware": probeWifiAwareAvailability(),
      "hasWifiDirectGo": false,
      "hasHotspotJoinApi": true,
      "hasNativeAwdl": true,
      "hasNl80211RawAwdl": false,
      "hasSystemQuickShareAirDropBridge": false,
    ]
  }

  private func probeWifiAwareAvailability() -> Bool {
    #if canImport(WiFiAware)
    if #available(iOS 26.0, *) {
      return true
    }
    #endif
    return ProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 26
  }

  private func startBleScan() {
    if central == nil {
      central = CBCentralManager(delegate: self, queue: .main)
    }
    if central?.state == .poweredOn {
      central?.scanForPeripherals(
        withServices: [Self.nadagoServiceUUID, Self.mtaServiceUUID, Self.quickShareServiceUUID],
        options: [CBCentralManagerScanOptionAllowDuplicatesKey: true]
      )
    }
  }

  private func startBleAdvertise(localName: String) {
    let adv: [String: Any] = [
      CBAdvertisementDataLocalNameKey: String(localName.prefix(16)),
      CBAdvertisementDataServiceUUIDsKey: [Self.nadagoServiceUUID, Self.mtaServiceUUID],
    ]
    pendingAdvertisement = adv
    if peripheral == nil {
      peripheral = CBPeripheralManager(delegate: self, queue: .main)
    }
    if peripheral?.state == .poweredOn {
      peripheral?.startAdvertising(adv)
    }
  }

  private func joinHotspot(
    ssid: String,
    passphrase: String,
    joinOnce: Bool,
    reply: @escaping FlutterResult
  ) {
    let config = NEHotspotConfiguration(ssid: ssid, passphrase: passphrase, isWEP: false)
    config.joinOnce = joinOnce
    NEHotspotConfigurationManager.shared.apply(config) { [weak self] error in
      DispatchQueue.main.async {
        if let nsError = error as NSError? {
          if nsError.domain == NEHotspotConfigurationErrorDomain &&
             nsError.code == NEHotspotConfigurationError.alreadyAssociated.rawValue {
            self?.activeHotspotSsid = ssid
            reply(["joined": true, "ssid": ssid])
          } else {
            reply(FlutterError(code: "hotspot_join", message: nsError.localizedDescription, details: nil))
          }
        } else {
          self?.activeHotspotSsid = ssid
          reply(["joined": true, "ssid": ssid])
        }
      }
    }
  }

  func centralManagerDidUpdateState(_ central: CBCentralManager) {
    if central.state == .poweredOn {
      central.scanForPeripherals(
        withServices: [Self.nadagoServiceUUID, Self.mtaServiceUUID, Self.quickShareServiceUUID],
        options: [CBCentralManagerScanOptionAllowDuplicatesKey: true]
      )
    }
  }

  func centralManager(
    _ central: CBCentralManager,
    didDiscover peripheral: CBPeripheral,
    advertisementData: [String: Any],
    rssi RSSI: NSNumber
  ) {
    let manufacturer = (advertisementData[CBAdvertisementDataManufacturerDataKey] as? Data).map { [UInt8]($0) } ?? []
    let serviceData = (advertisementData[CBAdvertisementDataServiceDataKey] as? [CBUUID: Data])?.reduce(
      into: [String: [UInt8]]()
    ) { result, pair in
      result[pair.key.uuidString] = [UInt8](pair.value)
    } ?? [:]
    channel.invokeMethod("onBleDiscovered", arguments: [
      "id": peripheral.identifier.uuidString,
      "name": peripheral.name ?? (advertisementData[CBAdvertisementDataLocalNameKey] as? String) ?? "",
      "rssi": RSSI.intValue,
      "manufacturerData": manufacturer,
      "serviceData": serviceData,
    ])
  }

  func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
    if peripheral.state == .poweredOn, let adv = pendingAdvertisement {
      peripheral.startAdvertising(adv)
    }
  }
}
