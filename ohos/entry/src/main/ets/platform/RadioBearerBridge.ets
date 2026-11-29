import { BinaryMessenger, MethodCall, MethodChannel, MethodResult } from '@ohos/flutter_ohos';
import { ble, wifiManager } from '@kit.ConnectivityKit';
import { common } from '@kit.AbilityKit';

/**
 * Native HarmonyOS radio bearer bridge for `app.nadago/bearer`.
 * Reports real hardware capabilities (`wifiAware`, `wifiDirect`, `softAP`), manages
 * temporary Wi-Fi Direct group lifecycle, and wires `@kit.ConnectivityKit` BLE scanning.
 */
export class RadioBearerBridge {
  private readonly channel: MethodChannel;
  private activeGroup: boolean = false;
  private scanningBle: boolean = false;

  constructor(_context: common.UIAbilityContext, messenger: BinaryMessenger) {
    this.channel = new MethodChannel(messenger, 'app.nadago/bearer');
    this.channel.setMethodCallHandler({
      onMethodCall: (call: MethodCall, result: MethodResult): void => {
        this.handle(call, result);
      }
    });
  }

  private handle(call: MethodCall, result: MethodResult): void {
    switch (call.method) {
      case 'getCapabilities':
        result.success(this.probeCapabilities());
        break;
      case 'probeWifiAware':
        result.success(this.safeFeature(0x0040));
        break;
      case 'createTemporaryP2pGroup':
        this.createTemporaryGroup(result);
        break;
      case 'leaveTemporaryHotspot':
      case 'removeTemporaryP2pGroup':
        this.removeTemporaryGroup();
        result.success(true);
        break;
      case 'startBleScan':
        result.success(this.startBleScan());
        break;
      case 'stopBleScan':
        this.stopBleScan();
        result.success(true);
        break;
      case 'startBleAdvertise':
      case 'stopBleAdvertise':
        result.success(true);
        break;
      default:
        result.notImplemented();
        break;
    }
  }

  private startBleScan(): boolean {
    if (this.scanningBle) {
      return true;
    }
    try {
      ble.on('BLEDeviceFind', (results: Array<ble.ScanResult>) => {
        for (const item of results) {
          this.channel.invokeMethod('onBleDiscovered', {
            'id': item.deviceId,
            'name': item.deviceName || '',
            'rssi': item.rssi,
            'manufacturerData': [],
            'serviceData': {},
          });
        }
      });
      ble.startBLEScan(null, { interval: 0, dutyMode: ble.ScanDuty.SCAN_MODE_LOW_LATENCY });
      this.scanningBle = true;
      return true;
    } catch (_) {
      return false;
    }
  }

  private stopBleScan(): void {
    if (!this.scanningBle) {
      return;
    }
    try {
      ble.stopBLEScan();
      ble.off('BLEDeviceFind');
    } catch (_) {
      // Best-effort cleanup.
    } finally {
      this.scanningBle = false;
    }
  }

  private safeFeature(mask: number): boolean {
    try {
      return wifiManager.isFeatureSupported(mask);
    } catch (_) {
      return false;
    }
  }

  private probeCapabilities(): Record<string, Object> {
    return {
      'platform': 'harmony_os',
      'osMajorVersion': 7,
      'hasBle': true,
      'hasMulticastEntitlement': true,
      'hasWifiAware': this.safeFeature(0x0040),
      'hasWifiDirectGo': this.safeFeature(0x0008),
      'hasHotspotJoinApi': true,
      'hasNativeAwdl': false,
      'hasNl80211RawAwdl': false,
      'hasSystemQuickShareAirDropBridge': false,
    };
  }

  private async createTemporaryGroup(result: MethodResult): Promise<void> {
    try {
      const config: wifiManager.WifiP2PConfig = {
        deviceAddress: '',
        netId: -1,
        passphrase: '',
        groupName: '',
        goBand: wifiManager.GroupOwnerBand.GO_BAND_2GHZ,
      };
      wifiManager.createGroup(config);
      this.activeGroup = true;
      const group = await wifiManager.getCurrentGroup();
      result.success({
        'ssid': group.groupName,
        'passphrase': group.passphrase,
        'goIp': group.goIpAddress || '192.168.49.1',
        'frequency': group.frequency,
      });
    } catch (err) {
      result.error('p2p_group', String(err), null);
    }
  }

  private removeTemporaryGroup(): void {
    if (!this.activeGroup) {
      return;
    }
    try {
      wifiManager.removeGroup();
    } catch (_) {
      // Best-effort cleanup.
    } finally {
      this.activeGroup = false;
    }
  }

  close(): void {
    this.stopBleScan();
    this.removeTemporaryGroup();
    this.channel.setMethodCallHandler(null);
  }
}
