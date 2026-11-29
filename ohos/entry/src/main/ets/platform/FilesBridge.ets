import { common, Want } from '@kit.AbilityKit';
import { fileIo, picker } from '@kit.CoreFileKit';
import { systemShare } from '@kit.ShareKit';
import { util } from '@kit.ArkTS';
import { BinaryMessenger, MethodCall, MethodChannel, MethodResult } from '@ohos/flutter_ohos';

const shareAction = 'ohos.want.action.sendData';
const viewAction = 'ohos.want.action.viewData';
const batchLimit = 50;

export function isFileActivation(want: Want): boolean {
  return want.action === shareAction || (want.action === viewAction && !!want.uri);
}

/** Copies transient, user-authorized URIs into the app cache before Dart uses them. */
export class FilesBridge {
  private readonly channel: MethodChannel;
  private readonly context: common.UIAbilityContext;
  private pending: string[] = [];
  private pendingError = false;
  private dartReady = false;
  private active = true;

  constructor(context: common.UIAbilityContext, messenger: BinaryMessenger) {
    this.context = context;
    this.channel = new MethodChannel(messenger, 'app.nadago/files');
    this.channel.setMethodCallHandler({
      onMethodCall: (call: MethodCall, result: MethodResult): void => {
        this.handle(call, result).catch(() => result.error('files', 'File operation failed', null));
      }
    });
  }

  async importShare(want: Want): Promise<void> {
    try {
      const uris: string[] = [];
      if (want.action === shareAction) {
        try {
          const data = await systemShare.getSharedData(want);
          for (const record of data.getRecords()) {
            if (record.uri) {
              uris.push(record.uri);
            }
          }
        } catch (_) {
          if (!want.uri) {
            throw new Error('The share did not provide file data');
          }
        }
      }
      if (uris.length === 0 && want.uri) {
        uris.push(want.uri);
      }
      const paths = await this.stage(uris);
      if (this.active && paths.length > 0) {
        if (this.dartReady) {
          this.channel.invokeMethod('incoming', paths);
        } else {
          this.pending = this.pending.concat(paths).slice(0, batchLimit);
        }
      }
    } catch (_) {
      if (this.active && this.dartReady) {
        this.channel.invokeMethod('importError', null);
      } else if (this.active) {
        this.pendingError = true;
      }
    }
  }

  private async handle(call: MethodCall, result: MethodResult): Promise<void> {
    switch (call.method) {
      case 'takeIncoming': {
        this.dartReady = true;
        const paths = this.pending;
        this.pending = [];
        result.success(paths);
        if (this.pendingError) {
          this.pendingError = false;
          this.channel.invokeMethod('importError', null);
        }
        return;
      }
      case 'pick': {
        const options = new picker.DocumentSelectOptions();
        options.maxSelectNumber = batchLimit;
        const selected = await new picker.DocumentViewPicker(this.context).select(options);
        result.success(await this.stage(selected));
        return;
      }
      case 'export': {
        const path = call.argument('path') as string;
        const name = call.argument('name') as string;
        const options = new picker.DocumentSaveOptions();
        options.newFileNames = [name];
        const destinations = await new picker.DocumentViewPicker(this.context).save(options);
        const destination = destinations[0];
        if (destination) {
          const target = await fileIo.open(destination, fileIo.OpenMode.WRITE_ONLY | fileIo.OpenMode.TRUNC);
          try {
            await fileIo.copyFile(path, target.fd);
          } finally {
            await fileIo.close(target);
          }
        }
        result.success(null);
        return;
      }
      default:
        result.notImplemented();
    }
  }

  private async stage(uris: string[]): Promise<string[]> {
    const paths: string[] = [];
    for (const uri of uris.slice(0, batchLimit)) {
      if (!uri.startsWith('file://')) {
        continue;
      }
      const source = await fileIo.open(uri, fileIo.OpenMode.READ_ONLY);
      try {
        const name = source.name.replace(/[\\/\u0000-\u001f]/g, '_');
        if (name.length === 0 || name === '.' || name === '..' || !(await fileIo.stat(source.fd)).isFile()) {
          continue;
        }
        const directory = this.context.cacheDir + '/nadago-import-' + util.generateRandomUUID();
        await fileIo.mkdir(directory);
        const path = directory + '/' + name;
        try {
          await fileIo.copyFile(source.fd, path);
          paths.push(path);
        } catch (_) {
          await fileIo.rmdir(directory);
          throw new Error('Unable to stage the shared file');
        }
      } finally {
        await fileIo.close(source);
      }
    }
    return paths;
  }

  close(): void {
    this.active = false;
    this.channel.setMethodCallHandler(null);
  }
}
