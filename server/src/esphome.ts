import type { DeviceInfo } from '../../shared/types.ts';
import { baseUrl, requestJson, type Endpoint, type FetchResult, type PowerState } from './wled.ts';

/**
 * An ESPHome light that takes DDP frames (a KAUF bulb with its "WLED / DDP" effect, or any
 * ESPHome light with a DDP effect): one LED as the site sees it. Frames go to it over DDP like
 * to a WLED device (port 4048; it takes the first RGB of each packet); everything else goes
 * through ESPHome's web server (REST): its state, on and off, brightness, a color, and switching
 * on its DDP mode before a stream.
 *
 * ESPHome names its entities two ways in the web server's paths, by version: by object id
 * (/light/kauf_bulb) or by name (/light/Kauf Bulb). The light, its DDP mode and the device's
 * name are found once from the server's event stream, which says every entity's state, with its
 * id, as soon as it connects (see discover), and looked up again now and then.
 */

/** The port ESPHome lights with DDP listen on (KAUF's DDP component; the standard DDP port). */
export const ESPHOME_DDP_PORT = 4048;
/** A KAUF bulb's option of its "Effect" select that has it take DDP (and WLED) packets. */
const DDP_OPTION = /\bddp\b/i;
/** What the event stream tells, kept this long before it is read again. */
const DISCOVER_MS = 10 * 60_000;
/** The event stream says every state at once; past this, what came is all there is. */
const DISCOVER_WAIT_MS = 2500;

interface Entity {
  /** The path after the host: light/kauf_bulb, or light/Kauf%20Bulb. */
  path: string;
  name: string;
}

/** What the event stream told of one device. */
export interface Discovered {
  /** The device's name (its friendly name, the page's title). */
  name: string | null;
  light: Entity | null;
  /** A select that switches the bulb's DDP mode (KAUF: "Effect"), with its DDP option. */
  ddpSelect: (Entity & { option: string; value: string | null }) | null;
  /** The light's own effect that takes DDP, when it has one (an ESPHome DDP light effect). */
  ddpEffect: string | null;
  /** Not in real ESPHome (always 4048): the DDP port of a fake light in development and tests. */
  ddpPort?: number;
  at: number;
}

const found = new Map<string, Discovered>();

/** For tests: forget what was found. */
export function forgetDiscovered() {
  found.clear();
  shown.clear();
}

/**
 * The DDP color each light shows now, by its address (see noteFrame). KAUF's bulb shows a DDP
 * frame as raw values: its light keeps its own color, at brightness 0 meanwhile. A fade or a
 * brightness change starts from that, so the light seems to go dark at once, or flashes its own
 * color. Given the frame's color first, it fades from what it shows.
 */
const shown = new Map<string, [number, number, number]>();

/** The light was sent a DDP frame (its first LED is what it shows). A black one shows as off. */
export function noteFrame(ep: Endpoint, rgb: Uint8Array) {
  if (rgb.length < 3 || (!rgb[0] && !rgb[1] && !rgb[2])) shown.delete(baseUrl(ep));
  else shown.set(baseUrl(ep), [rgb[0], rgb[1], rgb[2]]);
}

/**
 * The path of an entity, from its id in an event: "light-kauf_bulb" (by object id) or
 * "light/Kauf Bulb" (by name, newer ESPHome).
 */
export function entityPath(id: string): { domain: string; path: string } | null {
  const slash = /^([a-z_]+)\/(.+)$/.exec(id);
  if (slash) return { domain: slash[1], path: `${slash[1]}/${slash[2].split('/').map(encodeURIComponent).join('/')}` };
  const dash = /^([a-z_]+)-(.+)$/.exec(id);
  return dash ? { domain: dash[1], path: `${dash[1]}/${encodeURIComponent(dash[2])}` } : null;
}

/** Reads what an ESPHome event stream says (its text, `event:` and `data:` lines) into what the site needs. */
export function parseEvents(text: string, at = Date.now()): Discovered {
  const out: Discovered = { name: null, light: null, ddpSelect: null, ddpEffect: null, at };
  let event = '';
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith('event:')) {
      event = line.slice(6).trim();
      continue;
    }
    if (!line.startsWith('data:')) continue;
    let data: any;
    try {
      data = JSON.parse(line.slice(5).trim());
    } catch {
      continue;
    }
    if (!data || typeof data !== 'object') continue;
    if (event === 'ping' && typeof data.title === 'string' && data.title.trim()) out.name ??= data.title.trim();
    if (event === 'ping' && Number.isInteger(data.ddp_port) && data.ddp_port > 0 && data.ddp_port < 65536) out.ddpPort = data.ddp_port;
    if (event !== 'state' || typeof data.id !== 'string') continue;
    const e = entityPath(data.id);
    if (!e) continue;
    const name = typeof data.name === 'string' ? data.name : '';
    if (e.domain === 'light' && !out.light) {
      out.light = { path: e.path, name };
      const effects: unknown[] = Array.isArray(data.effects) ? data.effects : [];
      const ddp = effects.find((x) => typeof x === 'string' && DDP_OPTION.test(x));
      if (typeof ddp === 'string') out.ddpEffect = ddp;
    }
    if (e.domain === 'select' && !out.ddpSelect && Array.isArray(data.option)) {
      const option = data.option.find((x: unknown) => typeof x === 'string' && DDP_OPTION.test(x));
      if (typeof option === 'string') out.ddpSelect = { path: e.path, name, option, value: typeof data.value === 'string' ? data.value : typeof data.state === 'string' ? data.state : null };
    }
  }
  return out;
}

/** Reads the device's event stream for a moment (see parseEvents). */
async function readEvents(ep: Endpoint, waitMs: number): Promise<FetchResult<Discovered>> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), waitMs);
  let text = '';
  try {
    const res = await fetch(`${baseUrl(ep)}/events`, { redirect: 'error', signal: ctl.signal, headers: { Accept: 'text/event-stream' } });
    if (!res.ok || !res.body) return { ok: false, status: res.status, error: `HTTP ${res.status}` };
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        text += dec.decode(value, { stream: true });
        // Everything it has comes at once; the light and a name are enough to stop early.
        const d = parseEvents(text);
        if (d.light && d.name && (d.ddpSelect || d.ddpEffect || text.length > 32_000)) break;
        if (text.length > 256_000) break;
      }
    } catch {
      // Aborted after waitMs: what came is all there is.
    }
    void reader.cancel().catch(() => {});
    return { ok: true, status: res.status, data: parseEvents(text) };
  } catch (e) {
    if (text) return { ok: true, status: 200, data: parseEvents(text) };
    const name = (e as Error)?.name;
    return { ok: false, status: 0, error: name === 'TimeoutError' || name === 'AbortError' ? 'Timed out' : 'Unreachable' };
  } finally {
    clearTimeout(timer);
  }
}

/** What the device has (its light, its DDP mode, its name), from its event stream, kept a while. */
export async function discover(ep: Endpoint, again = false): Promise<FetchResult<Discovered>> {
  const key = baseUrl(ep);
  const known = found.get(key);
  if (known?.light && !again && Date.now() - known.at < DISCOVER_MS) return { ok: true, status: 200, data: known };
  const r = await readEvents(ep, DISCOVER_WAIT_MS);
  if (r.ok && r.data.light) {
    found.set(key, r.data);
    return r;
  }
  // No event stream (or it said nothing of a light): KAUF's documented path.
  const g = await requestJson<{ id?: string }>(`${key}/light/kauf_bulb`, { timeoutMs: 2000 });
  if (g.ok && g.data && typeof g.data === 'object') {
    const d: Discovered = { name: r.ok ? r.data.name : null, light: { path: 'light/kauf_bulb', name: '' }, ddpSelect: r.ok ? r.data.ddpSelect : null, ddpEffect: null, ddpPort: r.ok ? r.data.ddpPort : undefined, at: Date.now() };
    found.set(key, d);
    return { ok: true, status: 200, data: d };
  }
  if (known?.light) return { ok: true, status: 200, data: known };
  if (!r.ok) return r;
  return { ok: false, status: r.status, error: 'Not an ESPHome light (no light in its web server)' };
}

interface LightState {
  state?: string;
  brightness?: number;
  color?: { r?: number; g?: number; b?: number };
  effect?: string;
}

const toPower = (s: LightState): PowerState | null =>
  typeof s?.state === 'string' ? { on: s.state.toUpperCase() === 'ON', bri: Math.max(1, Math.min(255, Math.round(s.brightness ?? 255))) } : null;

/** How long (seconds) the light fades when it is switched or its brightness or color changes: WLED's default. */
export const FADE_S = 0.7;

/** A POST to one of the device's entities (ESPHome takes the values in the query). */
function post(ep: Endpoint, path: string, action: string, query: Record<string, string | number> = {}, timeoutMs = 2000) {
  const q = new URLSearchParams(Object.entries(query).map(([k, v]) => [k, String(v)])).toString();
  return requestJson(`${baseUrl(ep)}/${path}/${action}${q ? `?${q}` : ''}`, { method: 'POST', timeoutMs });
}

async function lightPath(ep: Endpoint): Promise<FetchResult<string>> {
  const d = await discover(ep);
  return d.ok ? { ok: true, status: d.status, data: d.data.light!.path } : d;
}

/** Answers like a WLED one for what is not needed here (not an error). */
const done = <T>(data: T): FetchResult<T> => ({ ok: true, status: 200, data });

export const esphome = {
  async lightState(ep: Endpoint, timeoutMs = 1500): Promise<FetchResult<LightState>> {
    const p = await lightPath(ep);
    if (!p.ok) return p;
    const r = await requestJson<LightState>(`${baseUrl(ep)}/${p.data}`, { timeoutMs });
    // A changed path (the firmware was updated): look the light up again next time.
    if (!r.ok && r.status === 404) found.delete(baseUrl(ep));
    return r;
  },

  async info(ep: Endpoint, timeoutMs = 1500): Promise<FetchResult<DeviceInfo>> {
    const d = await discover(ep);
    if (!d.ok) return d;
    const s = await esphome.lightState(ep, timeoutMs);
    if (!s.ok) return s;
    return done(infoOf(d.data));
  },

  async infoAndPower(ep: Endpoint, timeoutMs = 1500): Promise<FetchResult<{ info: DeviceInfo; power: PowerState | null }>> {
    const d = await discover(ep);
    if (!d.ok) return d;
    const s = await esphome.lightState(ep, timeoutMs);
    if (!s.ok) return s;
    return done({ info: infoOf(d.data), power: toPower(s.data) });
  },

  async state(ep: Endpoint, timeoutMs = 1500): Promise<FetchResult<{ on?: boolean }>> {
    const s = await esphome.lightState(ep, timeoutMs);
    return s.ok ? done({ on: toPower(s.data)?.on }) : s;
  },

  /**
   * Whether the light takes DDP frames now: its DDP mode is on (KAUF's select, or the light's DDP
   * effect). A light with neither (an ESPHome light that always listens) is taken at its word.
   */
  async live(ep: Endpoint, timeoutMs = 1500): Promise<FetchResult<boolean>> {
    const d = await discover(ep, true);
    if (!d.ok) return d;
    if (d.data.ddpSelect) return done(d.data.ddpSelect.value === d.data.ddpSelect.option);
    if (d.data.ddpEffect) {
      const s = await esphome.lightState(ep, timeoutMs);
      return s.ok ? done(s.data.effect === d.data.ddpEffect) : s;
    }
    return done(true);
  },

  /** Switches on the light's DDP mode, so it shows the frames that come (see live). */
  async stream(ep: Endpoint): Promise<FetchResult<unknown>> {
    const d = await discover(ep);
    if (!d.ok) return d;
    const sel = d.data.ddpSelect;
    if (sel) {
      if (sel.value === sel.option) return done(null);
      const r = await post(ep, sel.path, 'set', { option: sel.option });
      if (r.ok) sel.value = sel.option;
      return r;
    }
    if (d.data.ddpEffect) return post(ep, d.data.light!.path, 'turn_on', { effect: d.data.ddpEffect });
    return done(null);
  },

  /**
   * Does what a WLED state change asks of a light: on and off, brightness, a color (a segment's
   * first color, or the first LED of an HTTP frame). WLED's real-time override (lor) needs
   * nothing: the light goes back to its own color by itself when DDP stops. Presets and restarts
   * are not for it.
   */
  async setState(ep: Endpoint, st: Record<string, any>, timeoutMs = 2000): Promise<FetchResult<unknown>> {
    if (st.ps != null) return { ok: false, status: 400, error: 'An ESPHome light has no WLED presets' };
    if (st.rb) return { ok: false, status: 400, error: 'Restart an ESPHome light from its own page' };
    const p = await lightPath(ep);
    if (!p.ok) return p;
    // A DDP frame it shows (see shown): it takes that color first, so what follows starts from it.
    const frame = shown.get(baseUrl(ep));
    if (st.on === false) {
      shown.delete(baseUrl(ep));
      if (frame) {
        const r = await post(ep, p.data, 'turn_on', { r: frame[0], g: frame[1], b: frame[2], transition: 0 }, timeoutMs);
        if (!r.ok) return r;
      }
      return post(ep, p.data, 'turn_off', { transition: FADE_S }, timeoutMs);
    }
    const rgb = colorOf(st);
    const query: Record<string, number> = {};
    if (typeof st.bri === 'number' && st.bri > 0) query.brightness = Math.min(255, Math.round(st.bri));
    if (rgb) Object.assign(query, { r: rgb[0], g: rgb[1], b: rgb[2] });
    // Nothing for the light (WLED's real-time override, lor): nothing is sent.
    if (st.on !== true && !Object.keys(query).length) return done(null);
    shown.delete(baseUrl(ep));
    if (frame && !rgb) {
      // Brighter or dimmer while it shows DDP: in the frame's color, at once (a fade would start
      // from dark). The frames that follow show at the new brightness.
      Object.assign(query, { r: frame[0], g: frame[1], b: frame[2], transition: 0 });
    } else {
      // An HTTP frame: no fade between frames. Anything else fades, as WLED does.
      query.transition = Array.isArray(st.seg?.i) ? 0 : FADE_S;
    }
    return post(ep, p.data, 'turn_on', query, timeoutMs);
  }
};

/** A color in a WLED state: a segment's first color, or the first LED of a frame (seg.i, hex). */
function colorOf(st: Record<string, any>): [number, number, number] | null {
  const seg = Array.isArray(st.seg) ? st.seg[0] : st.seg;
  const col = seg?.col?.[0];
  if (Array.isArray(col) && col.length >= 3) return [col[0], col[1], col[2]].map((v) => Math.max(0, Math.min(255, Math.round(v)))) as [number, number, number];
  const hex = Array.isArray(seg?.i) ? seg.i.find((x: unknown) => typeof x === 'string' && /^[0-9a-f]{6}$/i.test(x)) : null;
  if (typeof hex === 'string') {
    const n = parseInt(hex, 16);
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  }
  return null;
}

function infoOf(d: Discovered): DeviceInfo {
  // One LED, with no data line to wait for (see maxFps).
  return { ver: 'ESPHome', name: d.name ?? undefined, arch: 'esphome', leds: { count: 1 }, ddpport: d.ddpPort ?? ESPHOME_DDP_PORT, outputs: [{ len: 1, type: 43 }] };
}
