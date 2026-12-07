import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import Database from 'better-sqlite3';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../src/app.ts';
import { createAuth } from '../src/auth.ts';
import { loadConfig } from '../src/config.ts';
import { openDatabase } from '../src/db.ts';
import { Bus } from '../src/events.ts';
import { entityPath, forgetDiscovered, noteFrame, parseEvents } from '../src/esphome.ts';
import { LightSender, type DeviceTarget } from '../src/lightSender.ts';
import { Lights } from '../src/lights.ts';
import { wled } from '../src/wled.ts';
import { startMockEsphome } from '../../scripts/mock-esphome.ts';

type Mock = Awaited<ReturnType<typeof startMockEsphome>>;
let mock: Mock | null = null;
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function until(ok: () => boolean, ms = 4000) {
  const end = Date.now() + ms;
  while (!ok()) {
    if (Date.now() > end) throw new Error('Timed out waiting');
    await wait(20);
  }
}

beforeEach(() => forgetDiscovered());
afterEach(async () => {
  await mock?.close();
  mock = null;
});

describe('ESPHome events', () => {
  it('finds the light, the DDP select and the name, in both ways ESPHome names entities', () => {
    const byId = parseEvents(
      [
        'event: ping',
        'data: {"title":"Kauf Bulb","comment":"","ota":true}',
        '',
        'event: state',
        'data: {"id":"sensor-wifi","value":-60}',
        '',
        'event: state',
        'data: {"id":"light-kauf_bulb","state":"ON","brightness":200}',
        '',
        'event: state',
        'data: {"id":"select-effect","value":"None","option":["None","WLED / DDP"]}',
        ''
      ].join('\n')
    );
    expect(byId.name).toBe('Kauf Bulb');
    expect(byId.light?.path).toBe('light/kauf_bulb');
    expect(byId.ddpSelect).toMatchObject({ path: 'select/effect', option: 'WLED / DDP', value: 'None' });

    const byName = parseEvents('event: state\ndata: {"id":"light/Kauf Bulb","name":"Kauf Bulb","state":"OFF","effects":["None","DDP"]}\n');
    expect(byName.light?.path).toBe('light/Kauf%20Bulb');
    expect(byName.ddpEffect).toBe('DDP');
    expect(byName.ddpSelect).toBeNull();
  });

  it('reads entity ids into paths', () => {
    expect(entityPath('light-kauf_bulb')).toEqual({ domain: 'light', path: 'light/kauf_bulb' });
    expect(entityPath('select/Effect')).toEqual({ domain: 'select', path: 'select/Effect' });
    expect(entityPath('nonsense')).toBeNull();
  });
});

describe.each(['object-id', 'name'] as const)('an ESPHome light named by %s', (naming) => {
  it('answers the WLED client: info, power, colors, and no presets or settings', async () => {
    mock = await startMockEsphome(0, { naming });
    const ep = { host: '127.0.0.1', port: mock.port, kind: 'esphome' as const };

    const info = await wled.info(ep, 4000);
    expect(info.ok && info.data).toMatchObject({ name: 'Kauf Bulb', leds: { count: 1 }, ddpport: mock.ddpPort });
    const ip = await wled.infoAndPower(ep, 4000);
    expect(ip.ok && ip.data.power).toEqual({ on: true, bri: 200 });

    expect((await wled.power(ep, false)).ok).toBe(true);
    expect(mock.light.on).toBe(false);
    expect((await wled.applyColor(ep, [10, 20, 30], 120)).ok).toBe(true);
    expect(mock.light).toMatchObject({ on: true, bri: 120, rgb: [10, 20, 30] });
    expect((await wled.brightness(ep, 50)).ok).toBe(true);
    expect(mock.light.bri).toBe(50);

    const presets = await wled.presets(ep);
    expect(presets.ok && presets.data).toEqual([]);
    expect((await wled.applyPreset(ep, 1)).ok).toBe(false);
    expect((await wled.config(ep)).ok).toBe(false);
    // No WLED request ever went to it.
    expect(mock.requests.some((r) => r.url.startsWith('/json'))).toBe(false);
  });

  it('fades when switched, and takes frames at once', async () => {
    mock = await startMockEsphome(0, { naming });
    const ep = { host: '127.0.0.1', port: mock.port, kind: 'esphome' as const };
    const last = () => decodeURIComponent(mock!.requests.at(-1)!.url);
    expect((await wled.power(ep, false)).ok).toBe(true);
    expect(last()).toMatch(/\/turn_off\?transition=0\.7$/);
    expect((await wled.brightness(ep, 90)).ok).toBe(true);
    expect(last()).toMatch(/\/turn_on\?brightness=90&transition=0\.7$/);
    expect((await wled.setState(ep, { on: true, seg: { id: 0, i: ['ff0000'] } })).ok).toBe(true);
    expect(last()).toMatch(/r=255&g=0&b=0&transition=0$/);
    // Nothing for the light (WLED's real-time override): nothing is sent.
    const n = mock.requests.length;
    expect((await wled.setState(ep, { lor: 1 })).ok).toBe(true);
    expect(mock.requests.length).toBe(n);
  });

  it('is live only in its DDP mode, which a stream switches on', async () => {
    mock = await startMockEsphome(0, { naming });
    const ep = { host: '127.0.0.1', port: mock.port, kind: 'esphome' as const };
    const before = await wled.live(ep);
    expect(before.ok && before.data).toBe(false);
    expect((await wled.stream(ep)).ok).toBe(true);
    expect(mock.effect.value).toBe('WLED / DDP');
    const after = await wled.live(ep);
    expect(after.ok && after.data).toBe(true);
  });
});

describe('frames to an ESPHome light', () => {
  const device = (m: Mock, info: DeviceTarget['info']): DeviceTarget => ({ id: 'bulb', name: 'Porch bulb', host: '127.0.0.1', port: m.port, enabled: true, kind: 'esphome', info });

  it('go over DDP once its DDP mode is on, and it shows the first LED', async () => {
    mock = await startMockEsphome(0);
    const info = await wled.info({ host: '127.0.0.1', port: mock.port, kind: 'esphome' }, 4000);
    expect(info.ok).toBe(true);
    const d = device(mock, info.ok ? info.data : null);
    const sender = new LightSender();
    try {
      const m = mock;
      // A changing color: a frame the light already shows is not sent again for a second.
      let n = 0;
      const timer = setInterval(() => sender.send(d, new Uint8Array([200, 40, 10 + (n++ % 2)])), 30);
      try {
        await until(() => m.ddp.shown > 3 && sender.status('bulb')?.mode === 'udp');
      } finally {
        clearInterval(timer);
      }
      expect(m.effect.value).toBe('WLED / DDP');
      expect(m.ddp.last.slice(0, 2)).toEqual([200, 40]);
      // Nothing went over HTTP as a frame.
      expect(m.requests.filter((r) => r.url.includes('turn_on') && r.url.includes('r=')).length).toBe(0);
      // Switched off, it fades from the frame it shows.
      expect((await wled.power(d, false)).ok).toBe(true);
      expect(m.requests.slice(-2).map((r) => r.url.replace(/^\/light\/kauf_bulb\//, ''))).toEqual([expect.stringMatching(/^turn_on\?r=200&g=40&b=1[01]&transition=0$/), 'turn_off?transition=0.7']);
    } finally {
      sender.close();
    }
  });

  it('fade out from the color they show, and change brightness in it', async () => {
    mock = await startMockEsphome(0);
    const ep = { host: '127.0.0.1', port: mock.port, kind: 'esphome' as const };
    const urls = () => mock!.requests.filter((r) => r.method === 'POST').map((r) => decodeURIComponent(r.url).replace(/^\/light\/kauf_bulb\//, ''));
    noteFrame(ep, new Uint8Array([200, 40, 10, 0, 0, 0]));
    expect((await wled.brightness(ep, 60)).ok).toBe(true);
    noteFrame(ep, new Uint8Array([90, 0, 30]));
    expect((await wled.power(ep, false)).ok).toBe(true);
    // Once off, it shows no frame: it fades in to its own color.
    expect((await wled.power(ep, true, 120)).ok).toBe(true);
    // A black frame shows as off: nothing to fade from.
    noteFrame(ep, new Uint8Array([0, 0, 0]));
    expect((await wled.power(ep, false)).ok).toBe(true);
    expect(urls()).toEqual([
      'turn_on?brightness=60&r=200&g=40&b=10&transition=0',
      'turn_on?r=90&g=0&b=30&transition=0',
      'turn_off?transition=0.7',
      'turn_on?brightness=120&transition=0.7',
      'turn_off?transition=0.7'
    ]);
    expect(mock.light).toMatchObject({ on: false, bri: 120, rgb: [90, 0, 30] });
  });

  it('a light switched off is switched on for them, and off again after', async () => {
    mock = await startMockEsphome(0, { select: false });
    mock.light.on = false;
    const info = await wled.info({ host: '127.0.0.1', port: mock.port, kind: 'esphome' }, 4000);
    const d = { ...device(mock, info.ok ? info.data : null), switchedOff: true, enabled: false };
    const sender = new LightSender();
    try {
      const m = mock;
      sender.send(d, new Uint8Array([0, 0, 255]));
      await until(() => m.light.on && m.ddp.shown > 0);
      sender.end(d);
      await until(() => !m.light.on);
    } finally {
      sender.close();
    }
  });
});

describe('ESPHome lights in the app', () => {
  let tmp = '';
  afterEach(() => tmp && fs.rmSync(tmp, { recursive: true, force: true }));

  it('are added, tested and listed as their kind, and refuse WLED settings', async () => {
    mock = await startMockEsphome(0);
    const db = openDatabase(':memory:');
    const bus = new Bus();
    const lights = new Lights(db, bus);
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'wled-test-'));
    const app = createApp({ config: { ...loadConfig({}), webDir: '/nonexistent', databasePath: path.join(tmp, 'db.sqlite') }, db, bus, lights, discover: async () => [] });
    await createAuth(db, { secureCookie: false }).createUser('admin', 'correct horse battery');
    const jar = new Map<string, string>();
    const call = async (method: string, url: string, body?: unknown) => {
      const cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
      const res = await app.request(url, { method, headers: { host: 'lights.lan', ...(body ? { 'content-type': 'application/json' } : {}), ...(cookie ? { cookie } : {}) }, body: body ? JSON.stringify(body) : undefined });
      for (const set of res.headers.getSetCookie()) {
        const [k, v] = set.split(';')[0].split('=');
        jar.set(k, v);
      }
      const text = await res.text();
      return { status: res.status, json: text ? JSON.parse(text) : null };
    };
    expect((await call('POST', '/api/auth/login', { username: 'admin', password: 'correct horse battery' })).status).toBe(200);

    const probe = await call('POST', '/api/admin/probe', { host: '127.0.0.1', port: mock.port, kind: 'esphome' });
    expect(probe.json).toMatchObject({ ok: true, info: { name: 'Kauf Bulb' } });
    // As WLED, the same address is not a device.
    expect((await call('POST', '/api/admin/probe', { host: '127.0.0.1', port: mock.port })).json.ok).toBe(false);

    const added = await call('POST', '/api/admin/devices', { host: '127.0.0.1', port: mock.port, kind: 'esphome' });
    expect(added.status).toBe(201);
    expect(added.json).toMatchObject({ name: 'Kauf Bulb', kind: 'esphome' });
    expect(db.getDevice(added.json.id)?.kind).toBe('esphome');
    await lights.refreshStatus();
    const overview = await call('GET', '/api/admin/overview');
    expect(overview.json.devices.find((d: { id: string }) => d.id === added.json.id)).toMatchObject({ kind: 'esphome', online: true, info: { leds: { count: 1 } } });
    const settings = await call('GET', `/api/admin/devices/${added.json.id}/wled`);
    expect(settings.status).toBe(400);
    expect(settings.json.error).toMatch(/ESPHome light/);
    lights.stop();
  });

  it('a database from before kinds keeps its devices as WLED', () => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'wled-test-'));
    const file = path.join(tmp, 'old.sqlite');
    const old = new Database(file);
    old.exec("CREATE TABLE devices (id TEXT PRIMARY KEY, name TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 80, enabled INTEGER NOT NULL DEFAULT 1); INSERT INTO devices VALUES ('r', 'Roof', '10.0.0.2', 80, 1);");
    old.close();
    const db = openDatabase(file);
    expect(db.getDevice('r')).toEqual({ id: 'r', name: 'Roof', host: '10.0.0.2', port: 80, enabled: true });
    db.saveDevice({ id: 'b', name: 'Bulb', host: '10.0.0.3', port: 80, enabled: true, kind: 'esphome' });
    expect(db.getDevice('b')?.kind).toBe('esphome');
  });
});
