import { AbilityConstant, Want } from '@kit.AbilityKit';
import { FlutterAbility, FlutterEngine } from '@ohos/flutter_ohos';
import { GeneratedPluginRegistrant } from '../plugins/GeneratedPluginRegistrant';
import { FilesBridge, isFileActivation } from '../platform/FilesBridge';
import { MdnsBridge } from '../platform/MdnsBridge';
import { RadioBearerBridge } from '../platform/RadioBearerBridge';

export default class EntryAbility extends FlutterAbility {
  private files?: FilesBridge;
  private discovery?: MdnsBridge;
  private radioBearer?: RadioBearerBridge;
  private pending: Want[] = [];

  onCreate(want: Want, launchParam: AbilityConstant.LaunchParam): void {
    super.onCreate(want, launchParam);
    this.handleShare(want);
  }

  onNewWant(want: Want, launchParam: AbilityConstant.LaunchParam): void {
    super.onNewWant(want, launchParam);
    this.handleShare(want);
  }

  configureFlutterEngine(engine: FlutterEngine): void {
    super.configureFlutterEngine(engine);
    GeneratedPluginRegistrant.registerWith(engine);
    const messenger = engine.getDartExecutor().getBinaryMessenger();
    this.files = new FilesBridge(this.context, messenger);
    this.discovery = new MdnsBridge(this.context, messenger);
    this.radioBearer = new RadioBearerBridge(this.context, messenger);
    for (const want of this.pending) {
      this.files.importShare(want);
    }
    this.pending = [];
  }

  cleanUpFlutterEngine(engine: FlutterEngine): void {
    this.files?.close();
    this.discovery?.close();
    this.radioBearer?.close();
    this.files = undefined;
    this.discovery = undefined;
    this.radioBearer = undefined;
    super.cleanUpFlutterEngine(engine);
  }

  private handleShare(want: Want): void {
    if (!isFileActivation(want)) {
      return;
    }
    if (this.files) {
      this.files.importShare(want);
    } else {
      this.pending.push(want);
    }
  }
}
