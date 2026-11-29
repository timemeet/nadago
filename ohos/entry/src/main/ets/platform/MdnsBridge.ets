import { common } from '@kit.AbilityKit';
import { mdns } from '@kit.NetworkKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import {
  Any, BinaryMessenger, EventChannel, EventSink, MethodCall, MethodChannel, MethodResult, StreamHandler
} from '@ohos/flutter_ohos';

const channelName = 'fr.skyost.bonsoir';
type Service = mdns.LocalServiceInfo;
type ServiceFields = Map<string, string | number | string[] | Map<string, string>>;
type ServiceEvent = Map<string, string | ServiceFields>;

class MdnsEvents implements StreamHandler {
  private sink?: EventSink;
  private buffered: ServiceEvent[] = [];
  private readonly channel: EventChannel;

  constructor(messenger: BinaryMessenger, name: string) {
    this.channel = new EventChannel(messenger, name);
    this.channel.setStreamHandler(this);
  }

  onListen(_: Any, sink: EventSink): void {
    this.sink = sink;
    this.buffered.forEach((event) => sink.success(event));
    this.buffered = [];
  }

  onCancel(_: Any): void {
    this.sink = undefined;
    this.buffered = [];
  }

  emit(id: string, service?: Service): void {
    const event: ServiceEvent = new Map();
    event.set('id', id);
    if (service) {
      // Bonsoir's public Dart service model uses these keys on all platforms.
      const fields: ServiceFields = new Map();
      fields.set('service.name', service.serviceName);
      fields.set('service.type', service.serviceType);
      fields.set('service.port', service.port ?? 0);
      fields.set('service.hostAddresses', service.host ? [service.host.address] : []);
      const txt = new Map<string, string>();
      for (const entry of service.serviceAttribute ?? []) {
        // Quick Share publishes ASCII (base64url) TXT values.
        txt.set(entry.key, String.fromCharCode(...entry.value));
      }
      fields.set('service.attributes', txt);
      event.set('service', fields);
    }
    if (this.sink) {
      this.sink.success(event);
    } else if (this.buffered.length < 32) {
      this.buffered.push(event);
    }
  }

  close(): void {
    this.sink?.endOfStream();
    this.onCancel(null);
    this.channel.setStreamHandler(null);
  }
}

class Registration {
  readonly service: Service;
  readonly events: MdnsEvents;
  // Stop can arrive while a registration is still awaiting the OS callback.
  pending?: Promise<Service>;

  constructor(service: Service, events: MdnsEvents) {
    this.service = service;
    this.events = events;
  }
}

class Discovery {
  readonly browser: mdns.DiscoveryService;
  readonly events: MdnsEvents;
  readonly found = new Map<string, Service>();
  started = false;

  constructor(browser: mdns.DiscoveryService, events: MdnsEvents) {
    this.browser = browser;
    this.events = events;
  }

  close(): void {
    this.browser.off('serviceFound');
    this.browser.off('serviceLost');
    this.found.clear();
    try {
      if (this.started) {
        this.browser.stopSearchingMDNS();
      }
    } finally {
      this.events.close();
    }
  }
}

/** Harmony Network Kit host for the subset of Bonsoir used by Nadago. */
export class MdnsBridge {
  private readonly channel: MethodChannel;
  private readonly context: common.UIAbilityContext;
  private readonly messenger: BinaryMessenger;
  private readonly registrations = new Map<number, Registration>();
  private readonly discoveries = new Map<number, Discovery>();

  constructor(context: common.UIAbilityContext, messenger: BinaryMessenger) {
    this.context = context;
    this.messenger = messenger;
    this.channel = new MethodChannel(messenger, channelName);
    this.channel.setMethodCallHandler({
      onMethodCall: (call: MethodCall, result: MethodResult): void => {
        this.handle(call, result).catch(() => result.error('mdns', 'Local device discovery failed', null));
      }
    });
  }

  private async handle(call: MethodCall, result: MethodResult): Promise<void> {
    const id = call.argument('id') as number;
    switch (call.method) {
      case 'broadcast.initialize': {
        const attributes = call.argument('service.attributes') as Map<string, string>;
        const serviceAttribute: mdns.ServiceAttribute[] = [];
        attributes?.forEach((value, key) => {
          const bytes = value.split('').map((character) => character.charCodeAt(0));
          serviceAttribute.push({ key, value: bytes });
        });
        const service: Service = {
          serviceName: call.argument('service.name') as string,
          serviceType: call.argument('service.type') as string,
          port: call.argument('service.port') as number,
          serviceAttribute
        };
        const events = new MdnsEvents(this.messenger, channelName + '.broadcast.' + id);
        this.registrations.set(id, new Registration(service, events));
        break;
      }
      case 'broadcast.start': {
        const registration = this.registrations.get(id);
        if (!registration) {
          throw new Error('No registration');
        }
        registration.pending = mdns.addLocalService(this.context, registration.service);
        await registration.pending;
        if (this.registrations.get(id) === registration) {
          registration.events.emit('broadcastStarted', registration.service);
        }
        break;
      }
      case 'broadcast.stop':
        await this.stopBroadcast(id);
        break;
      case 'discovery.initialize': {
        const type = call.argument('type') as string;
        const discovery = new Discovery(
          mdns.createDiscoveryService(this.context, type),
          new MdnsEvents(this.messenger, channelName + '.discovery.' + id)
        );
        discovery.browser.on('serviceFound', (service: Service) => {
          discovery.found.set(service.serviceName, service);
          // A browse result may contain a host without the TXT record.
          // Resolve once before handing the complete endpoint to Dart.
          mdns.resolveLocalService(this.context, service).then((resolved) => {
            if (discovery.found.get(service.serviceName) === service) {
              discovery.events.emit('discoveryServiceResolved', resolved);
            }
          }).catch((error: BusinessError) => {
            hilog.warn(0xD000, 'NadagoMdns', 'Service resolution failed: %{public}d', error.code);
          });
        });
        discovery.browser.on('serviceLost', (service: Service) => {
          discovery.found.delete(service.serviceName);
          discovery.events.emit('discoveryServiceLost', service);
        });
        this.discoveries.set(id, discovery);
        break;
      }
      case 'discovery.start': {
        const discovery = this.discoveries.get(id);
        if (!discovery) {
          throw new Error('No discovery');
        }
        discovery.browser.startSearchingMDNS();
        discovery.started = true;
        break;
      }
      case 'discovery.stop': {
        const discovery = this.discoveries.get(id);
        this.discoveries.delete(id);
        discovery?.close();
        break;
      }
      default:
        result.notImplemented();
        return;
    }
    result.success(null);
  }

  private async stopBroadcast(id: number): Promise<void> {
    const registration = this.registrations.get(id);
    this.registrations.delete(id);
    if (!registration) {
      return;
    }
    try {
      if (registration.pending) {
        await registration.pending;
        await mdns.removeLocalService(this.context, registration.service);
      }
    } finally {
      registration.events.close();
    }
  }

  close(): void {
    this.channel.setMethodCallHandler(null);
    for (const discovery of this.discoveries.values()) {
      try {
        discovery.close();
      } catch (_) {
        // The application is already shutting down.
      }
    }
    this.discoveries.clear();
    for (const id of this.registrations.keys()) {
      this.stopBroadcast(id).catch(() => {});
    }
  }
}
