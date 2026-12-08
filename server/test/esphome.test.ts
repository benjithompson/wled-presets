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
import { entityPath, forgetDiscovered, onEsphomeNote, parseEvents } from '../src/esphome.ts';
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

  it('takes the main light, not a KAUF bulb’s hidden ones before it', () => {
    const d = parseEvents(
      [
        'event: ping',
        'data: {"title":"Kauf Bulb 59593c"}',
        'event: state',
        'data: {"name_id":"light/Warm RGB","id":"light-warm_rgb","domain":"light","name":"Warm RGB","entity_category":1,"is_disabled_by_default":true,"state":"OFF","effects":["None"]}',
        'event: state',
        'data: {"name_id":"light/Cold RGB","id":"light-cold_rgb","domain":"light","name":"Cold RGB","entity_category":1,"is_disabled_by_default":true,"state":"OFF","effects":["None"]}',
        'event: state',
        'data: {"name_id":"light/Kauf Bulb 59593c","id":"light-kauf_bulb_59593c","domain":"light","name":"Kauf Bulb 59593c","entity_category":0,"state":"ON","brightness":198,"effects":["None"]}',
        'event: state',
        'data: {"name_id":"select/Effect","id":"select-effect","domain":"select","name":"Effect","entity_category":1,"value":"WLED / DDP","option":["None","WLED / DDP"]}',
        ''
      ].join('\n')
    );
    expect(d.light).toEqual({ path: 'light/Kauf%20Bulb%2059593c', name: 'Kauf Bulb 59593c' });
    expect(d.ddpSelect).toMatchObject({ path: 'select/Effect', value: 'WLED / DDP', options: ['None', 'WLED / DDP'] });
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
    expect(last()).toMatch(/\/turn_off\?transition=1$/);
    expect((await wled.brightness(ep, 90)).ok).toBe(true);
    expect(last()).toMatch(/\/turn_on\?brightness=90&transition=1$/);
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

  /** A sender sending `rgb` (a changing color: one the light shows is not sent again for a second), until `ok`. */
  async function sendUntil(sender: LightSender, d: DeviceTarget, rgb: number[], ok: () => boolean) {
    let n = 0;
    const timer = setInterval(() => sender.send(d, new Uint8Array([rgb[0], rgb[1], rgb[2] + (n++ % 2)])), 30);
    try {
      await until(ok);
    } finally {
      clearInterval(timer);
    }
  }
  const settle = async (m: Mock) => {
    // Until no frame came for a while: a fade is over.
    let n = -1;
    while (n !== m.ddp.frames.length) {
      n = m.ddp.frames.length;
      await wait(150);
    }
  };

  it('go over DDP in raw mode, at the light’s brightness: its DDP mode on, its light off', async () => {
    mock = await startMockEsphome(0);
    const ep = { host: '127.0.0.1', port: mock.port, kind: 'esphome' as const };
    const info = await wled.info(ep, 4000);
    const d = device(mock, info.ok ? info.data : null);
    const sender = new LightSender();
    try {
      const m = mock;
      await sendUntil(sender, d, [200, 40, 10], () => m.ddp.raw && m.ddp.shown > 3 && sender.status('bulb')?.mode === 'udp');
      expect(m.effect.value).toBe('WLED / DDP');
      expect(m.light.on).toBe(false);
      // At its brightness, 200: as the light showed it.
      expect(m.ddp.last.slice(0, 2)).toEqual([157, 31]);
      // Nothing went over HTTP as a frame.
      expect(m.requests.filter((r) => r.url.includes('turn_on')).length).toBe(0);
      // On, as the site counts it, at its brightness.
      const p = await wled.infoAndPower(ep);
      expect(p.ok && p.data.power).toEqual({ on: true, bri: 200 });
    } finally {
      sender.close();
    }
  });

  it('go over DDP from a slow bulb too, as many a second as WLED gets, also while it answers slowly', async () => {
    // Its DDP mode takes longer than the sender waits before it asks whether frames show.
    mock = await startMockEsphome(0, { slowMs: 500 });
    const ep = { host: '127.0.0.1', port: mock.port, kind: 'esphome' as const };
    const info = await wled.info(ep, 4000);
    const d = device(mock, info.ok ? info.data : null);
    const sender = new LightSender();
    try {
      const m = mock;
      await sendUntil(sender, d, [20, 200, 40], () => m.ddp.raw && m.ddp.shown > 3 && sender.status('bulb')?.mode === 'udp');
      await wait(300);
      expect(sender.status('bulb')?.mode).toBe('udp');
      expect(m.requests.filter((r) => r.url.includes('turn_on')).length).toBe(0);
      expect(sender.rate(d)).toBe(60);
      // A slow answer to a check while it gets frames (a weak Wi-Fi link): as many.
      sender.send(d, new Uint8Array([20, 201, 40]));
      sender.checked(d, { ok: true, ms: 5000 });
      sender.checked(d, { ok: false, ms: 3000 });
      expect(sender.rate(d)).toBe(60);
      expect(sender.sending(d)).toEqual({ fps: 60, held: false });
    } finally {
      sender.close();
    }
  });

  it('dim and fade out smoothly in raw mode, then its DDP mode goes off', async () => {
    mock = await startMockEsphome(0);
    const ep = { host: '127.0.0.1', port: mock.port, kind: 'esphome' as const };
    const info = await wled.info(ep, 4000);
    const d = device(mock, info.ok ? info.data : null);
    const sender = new LightSender();
    try {
      const m = mock;
      await sendUntil(sender, d, [255, 0, 0], () => m.ddp.raw && m.ddp.shown > 3);
      await settle(m);
      const before = m.requests.length;

      // Dimmer: a fade of the frames over a second, with no request to the light.
      m.ddp.frames.length = 0;
      expect((await wled.brightness(ep, 50)).ok).toBe(true);
      await settle(m);
      const reds = m.ddp.frames.map((f) => f[0]);
      expect(reds.length).toBeGreaterThan(10);
      expect(reds.every((v, i) => i === 0 || v <= reds[i - 1])).toBe(true);
      expect(reds.some((v) => v > 60 && v < 180)).toBe(true);
      expect(m.ddp.last).toEqual([50, 0, 0]);
      expect(m.requests.length).toBe(before);
      const p = await wled.infoAndPower(ep);
      expect(p.ok && p.data.power).toEqual({ on: true, bri: 50 });

      // Off: a fade to dark, then its DDP mode off.
      m.ddp.frames.length = 0;
      expect((await wled.power(ep, false)).ok).toBe(true);
      await until(() => m.effect.value === 'None');
      const fading = m.ddp.frames.map((f) => f[0]);
      expect(fading.length).toBeGreaterThan(10);
      expect(fading.at(-1)).toBe(0);
      expect(fading.some((v) => v > 10 && v < 40)).toBe(true);
      const off = await wled.infoAndPower(ep);
      expect(off.ok && off.data.power?.on).toBe(false);
    } finally {
      sender.close();
    }
  });

  it('go in raw mode when the bulb’s event stream does not say its DDP select in time', async () => {
    mock = await startMockEsphome(0, { selectInEvents: false });
    const info = await wled.info({ host: '127.0.0.1', port: mock.port, kind: 'esphome' }, 8000);
    const d = device(mock, info.ok ? info.data : null);
    const sender = new LightSender();
    try {
      const m = mock;
      await sendUntil(sender, d, [200, 40, 10], () => m.ddp.raw && m.ddp.shown > 3);
      expect(m.effect.value).toBe('WLED / DDP');
      expect(m.requests.some((r) => r.url.startsWith('/select/effect?detail=all'))).toBe(true);
    } finally {
      sender.close();
    }
  });

  it('ready the light again while frames come, when readying it failed', async () => {
    mock = await startMockEsphome(0);
    const ep = { host: '127.0.0.1', port: mock.port, kind: 'esphome' as const };
    const info = await wled.info(ep, 4000);
    const d = device(mock, info.ok ? info.data : null);
    // The bulb refuses the first switch to its DDP mode.
    const m = mock;
    m.failNext.push('/select/effect/set');
    const sender = new LightSender();
    try {
      await sendUntil(sender, d, [200, 40, 10], () => m.ddp.raw && m.ddp.shown > 3);
      expect(m.effect.value).toBe('WLED / DDP');
      expect(m.light.on).toBe(false);
    } finally {
      sender.close();
    }
  }, 10000);

  it('switch the light off again when it is on while frames come (the request was lost)', async () => {
    mock = await startMockEsphome(0);
    const ep = { host: '127.0.0.1', port: mock.port, kind: 'esphome' as const };
    const info = await wled.info(ep, 4000);
    const d = device(mock, info.ok ? info.data : null);
    const sender = new LightSender();
    try {
      const m = mock;
      let n = 0;
      const timer = setInterval(() => sender.send(d, new Uint8Array([200, 40, 10 + (n++ % 9)])), 30);
      try {
        await until(() => m.ddp.raw && m.ddp.shown > 3);
        // Lost: its light is on again, past the moment raw mode began.
        await wait(3100);
        m.light.on = true;
        const p = await wled.infoAndPower(ep);
        expect(p.ok && p.data.power?.on).toBe(true);
        await until(() => !m.light.on);
        await until(() => m.ddp.raw);
      } finally {
        clearInterval(timer);
      }
    } finally {
      sender.close();
    }
  });

  it('go back to raw mode when raw mode ended while frames still come (a color, say)', async () => {
    mock = await startMockEsphome(0);
    const ep = { host: '127.0.0.1', port: mock.port, kind: 'esphome' as const };
    const info = await wled.info(ep, 4000);
    const d = device(mock, info.ok ? info.data : null);
    const sender = new LightSender();
    try {
      const m = mock;
      let n = 0;
      const timer = setInterval(() => sender.send(d, new Uint8Array([200, 40, 10 + (n++ % 9)])), 30);
      try {
        await until(() => m.ddp.raw && m.ddp.shown > 3);
        // A color: its light on, showing it, out of raw mode. The frames go on.
        expect((await wled.applyColor(ep, [0, 0, 255], 90)).ok).toBe(true);
        expect(m.light.on).toBe(true);
        await until(() => !m.light.on && m.ddp.raw, 6000);
        expect(m.effect.value).toBe('WLED / DDP');
      } finally {
        clearInterval(timer);
      }
    } finally {
      sender.close();
    }
  }, 10000);

  it('a light getting frames is on while it is readied for them, not switched off somewhere else', async () => {
    mock = await startMockEsphome(0);
    const ep = { host: '127.0.0.1', port: mock.port, kind: 'esphome' as const };
    const info = await wled.info(ep, 4000);
    const d = device(mock, info.ok ? info.data : null);
    const m = mock;
    // Its light off, not in its DDP mode, and the bulb refuses the first switches to it.
    m.light.on = false;
    m.failNext.push('/select/effect/set', '/select/effect/set', '/select/effect/set');
    const sender = new LightSender();
    try {
      let n = 0;
      const timer = setInterval(() => sender.send(d, new Uint8Array([200, 40, 10 + (n++ % 9)])), 30);
      try {
        await until(() => m.requests.some((r) => r.url.startsWith('/select/effect/set')));
        await wait(500);
        expect(m.effect.value).not.toBe('WLED / DDP');
        const p = await wled.infoAndPower(ep);
        expect(p.ok && p.data.power?.on).toBe(true);
        await until(() => m.ddp.raw, 9000);
      } finally {
        clearInterval(timer);
      }
    } finally {
      sender.close();
    }
  }, 15000);

  it('says when readying a light failed, and when it is in raw mode after all (an answer was lost)', async () => {
    const notes: string[] = [];
    onEsphomeNote((level, msg) => notes.push(`${level}: ${msg}`));
    mock = await startMockEsphome(0);
    const ep = { host: '127.0.0.1', port: mock.port, kind: 'esphome' as const };
    const info = await wled.info(ep, 4000);
    const d = device(mock, info.ok ? info.data : null);
    const m = mock;
    m.failNext.push('/select/effect/set', '/select/effect/set', '/select/effect/set');
    const sender = new LightSender();
    try {
      let n = 0;
      const timer = setInterval(() => sender.send(d, new Uint8Array([200, 40, 10 + (n++ % 9)])), 30);
      try {
        await until(() => notes.length > 0);
      } finally {
        clearInterval(timer);
      }
      expect(notes).toEqual([expect.stringMatching(/^warn: "Porch bulb" did not switch to its raw DDP mode/)]);
      // The bulb took it after all: its DDP mode on, its light off. A status check finds it so.
      await wait(3100);
      m.effect.value = 'WLED / DDP';
      m.light.on = false;
      const p = await wled.infoAndPower(d);
      expect(p.ok && p.data.power?.on).toBe(true);
      expect(notes.at(-1)).toBe('info: "Porch bulb" is in its raw DDP mode now');
      expect(notes.length).toBe(2);
    } finally {
      sender.close();
      onEsphomeNote(() => {});
    }
  }, 15000);

  it('a light found in its DDP mode with its light off is on (the site restarted while it streamed)', async () => {
    mock = await startMockEsphome(0);
    const ep = { host: '127.0.0.1', port: mock.port, kind: 'esphome' as const };
    mock.light.on = false;
    const off = await wled.infoAndPower(ep);
    expect(off.ok && off.data.power).toEqual({ on: false, bri: 200 });
    mock.effect.value = 'WLED / DDP';
    const on = await wled.infoAndPower(ep);
    expect(on.ok && on.data.power).toEqual({ on: true, bri: 200 });
    // A color ends it: the light shows the color.
    expect((await wled.applyColor(ep, [0, 0, 255], 90)).ok).toBe(true);
    expect(mock.light).toMatchObject({ on: true, bri: 90, rgb: [0, 0, 255] });
  });

  it('switched off showing its own color in its DDP mode, it fades, then the mode goes off', async () => {
    mock = await startMockEsphome(0);
    const ep = { host: '127.0.0.1', port: mock.port, kind: 'esphome' as const };
    mock.effect.value = 'WLED / DDP';
    expect((await wled.power(ep, false)).ok).toBe(true);
    expect(mock.requests.at(-1)?.url).toMatch(/turn_off\?transition=1$/);
    // Off meanwhile, though its light off and its DDP mode on would count as on.
    const p = await wled.infoAndPower(ep);
    expect(p.ok && p.data.power?.on).toBe(false);
    await until(() => mock!.effect.value === 'None');
  });

  it('a raw-mode light switched off fades in for frames, and out after', async () => {
    mock = await startMockEsphome(0);
    mock.light.on = false;
    const info = await wled.info({ host: '127.0.0.1', port: mock.port, kind: 'esphome' }, 4000);
    const d = { ...device(mock, info.ok ? info.data : null), switchedOff: true, enabled: false };
    const sender = new LightSender();
    try {
      const m = mock;
      await sendUntil(sender, d, [0, 0, 255], () => m.ddp.raw && m.ddp.last[2] > 190);
      // From dark.
      expect(m.ddp.frames.some((f) => f[2] > 0 && f[2] < 120)).toBe(true);
      sender.end(d);
      await until(() => m.effect.value === 'None');
      expect(m.ddp.last).toEqual([0, 0, 0]);
    } finally {
      sender.close();
    }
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
