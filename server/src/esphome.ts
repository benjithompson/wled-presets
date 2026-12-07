import type { DeviceInfo } from '../../shared/types.ts';
import { RealtimeOut } from './realtime.ts';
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
/**
 * What the event stream tells, kept this long before it is read again. Reading it is heavy for
 * a busy bulb (it stops answering for seconds), and a path that stops answering (a firmware
 * update) has it read again anyway (see lightState).
 */
const DISCOVER_MS = 6 * 60 * 60_000;
/** The event stream says every state at once; past this, what came is all there is... */
const DISCOVER_WAIT_MS = 2500;
/** ...unless the main light has not come yet: a busy bulb can take ten seconds to say it. */
const DISCOVER_MAX_MS = 10_000;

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
  ddpSelect: (Entity & { option: string; value: string | null; options?: string[] }) | null;
  /** The light's own effect that takes DDP, when it has one (an ESPHome DDP light effect). */
  ddpEffect: string | null;
  /** The light found is a setting or disabled by default: a later one may be the main light (see parseEvents). */
  lightAside?: boolean;
  /** Not in real ESPHome (always 4048): the DDP port of a fake light in development and tests. */
  ddpPort?: number;
  at: number;
}

const found = new Map<string, Discovered>();

/** For tests: forget what was found. */
export function forgetDiscovered() {
  found.clear();
  looking.clear();
  readying.clear();
  framesAt.clear();
  for (const key of [...raws.keys()]) stopRaw(key);
  offUntil.clear();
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
    // By name where it says one (ESPHome 2025.x warns, in its log, at each request by object id).
    const e = (typeof data.name_id === 'string' && entityPath(data.name_id)) || entityPath(data.id);
    if (!e) continue;
    const name = typeof data.name === 'string' ? data.name : '';
    // The device's main light. A KAUF bulb has two more, hidden ones first ("Warm RGB", "Cold
    // RGB": settings, disabled by default): a light that is a setting (entity_category) or
    // disabled by default gives way to the first one that is neither.
    const aside = !!data.entity_category || data.is_disabled_by_default === true;
    if (e.domain === 'light' && (!out.light || (out.lightAside && !aside))) {
      out.light = { path: e.path, name };
      out.lightAside = aside;
      const effects: unknown[] = Array.isArray(data.effects) ? data.effects : [];
      const ddp = effects.find((x) => typeof x === 'string' && DDP_OPTION.test(x));
      out.ddpEffect = typeof ddp === 'string' ? ddp : null;
    }
    if (e.domain === 'select' && !out.ddpSelect && Array.isArray(data.option)) {
      const option = data.option.find((x: unknown) => typeof x === 'string' && DDP_OPTION.test(x));
      if (typeof option === 'string') out.ddpSelect = { path: e.path, name, option, options: data.option.filter((x: unknown): x is string => typeof x === 'string'), value: typeof data.value === 'string' ? data.value : typeof data.state === 'string' ? data.state : null };
    }
  }
  return out;
}

/** Reads the device's event stream for a moment: its text (see parseEvents). */
async function readEvents(ep: Endpoint, waitMs: number, maxMs = waitMs): Promise<FetchResult<string>> {
  const ctl = new AbortController();
  let text = '';
  // At waitMs, with the main light known, what came is enough; else on until maxMs.
  const soft = setTimeout(() => {
    const d = parseEvents(text);
    if (d.light && !d.lightAside) ctl.abort();
  }, waitMs);
  const timer = setTimeout(() => ctl.abort(), maxMs);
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
        // The main light, its DDP mode and a name are enough to stop early.
        const d = parseEvents(text);
        if (d.light && !d.lightAside && d.name && (d.ddpSelect || d.ddpEffect || text.length > 32_000)) break;
        if (text.length > 256_000) break;
      }
    } catch {
      // Aborted after waitMs: what came is all there is.
    }
    void reader.cancel().catch(() => {});
    return { ok: true, status: res.status, data: text };
  } catch (e) {
    if (text) return { ok: true, status: 200, data: text };
    const name = (e as Error)?.name;
    return { ok: false, status: 0, error: name === 'TimeoutError' || name === 'AbortError' ? 'Timed out' : 'Unreachable' };
  } finally {
    clearTimeout(soft);
    clearTimeout(timer);
  }
}

/** Lookups on their way, one a device (see discover). */
const looking = new Map<string, Promise<FetchResult<Discovered>>>();

/**
 * What the device has (its light, its DDP mode, its name), from its event stream, kept a while.
 * Once old, what is known still answers while it is looked up again in the background: a busy
 * bulb's stream can take seconds, and a status check must not wait for it.
 */
export async function discover(ep: Endpoint, again = false): Promise<FetchResult<Discovered>> {
  const key = baseUrl(ep);
  const known = found.get(key);
  if (known?.light && !again) {
    if (Date.now() - known.at >= DISCOVER_MS) void lookUp(ep);
    return { ok: true, status: 200, data: known };
  }
  return lookUp(ep);
}

function lookUp(ep: Endpoint): Promise<FetchResult<Discovered>> {
  const key = baseUrl(ep);
  let p = looking.get(key);
  if (!p) {
    p = readDevice(ep).finally(() => looking.delete(key));
    looking.set(key, p);
  }
  return p;
}

/** A state as the event stream says it, for an entity asked for by its path. */
const asEvent = (data: unknown) => `\nevent: state\ndata: ${JSON.stringify(data)}\n`;

async function readDevice(ep: Endpoint): Promise<FetchResult<Discovered>> {
  const key = baseUrl(ep);
  const known = found.get(key);
  const r = await readEvents(ep, DISCOVER_WAIT_MS, DISCOVER_MAX_MS);
  let text = r.ok ? r.data : '';
  let d = parseEvents(text);
  // What the stream did not say in time (a busy bulb sends it slowly), asked for by KAUF's
  // paths: its Effect select, and its main light, named as the bulb is.
  const ask = async (path: string) => {
    const g = await requestJson<Record<string, unknown>>(`${key}/${path}?detail=all`, { timeoutMs: 2500 });
    if (g.ok && g.data && typeof g.data === 'object' && typeof g.data.id === 'string') text += asEvent(g.data);
  };
  if (!d.ddpSelect && !d.ddpEffect) await ask('select/effect');
  if (d.name && (!d.light || d.lightAside)) await ask(`light/${d.name.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '')}`);
  if (!d.light) await ask('light/kauf_bulb');
  d = parseEvents(text);
  if (d.light) {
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

/** How long the light fades when it is switched or dimmed, in whole seconds (ESPHome's web server takes no fractions). */
export const FADE_S = 1;
const FADE_MS = FADE_S * 1000;
/** How often a fade's frame goes out while nothing else sends one. */
const FADE_STEP_MS = 1000 / 30;

/**
 * KAUF's bulb in its DDP mode shows each frame in one of two ways:
 * - With its light on, it scales a frame so the brightest channel is the light's brightness,
 *   without gamma. Every REST call shows the light's own color, gamma-corrected, until the next
 *   frame comes. So a fade or a dimming jumps, and a fade out starts from dark.
 * - With its light off, it shows a frame as it comes (its raw mode).
 *
 * So the site runs it in raw mode while it streams, and does what WLED does itself: it scales the
 * frames by the light's brightness, fades a change of brightness over FADE_S, and fades out
 * before it switches the DDP mode off. A light in its DDP mode with its light off counts as on
 * (see powerOf); off is DDP mode off and the light off.
 */
interface Raw {
  ep: Endpoint;
  port: number;
  /** The last frame's first LED, as it came (before the brightness), and when it came. */
  frame: [number, number, number] | null;
  frameAt: number;
  /** A fade: the level it starts from, when, and the level it goes to (0 to 255). */
  from: number;
  at: number;
  to: number;
  /** Fading out: off when the fade ends. */
  off: boolean;
  /** The light's brightness (1 to 255): its level while on. */
  bri: number;
  /** When raw mode began: a report from before the light was switched off for it is old. */
  since: number;
  timer: ReturnType<typeof setInterval> | null;
}
const raws = new Map<string, Raw>();
/** Readying a light for frames (see stream): when it was last tried, whether it runs now, and whether it failed. */
const readying = new Map<string, { at: number; trying: boolean; failed: boolean }>();
/** How often readying a light for frames is tried again while frames come and it is not in raw mode. */
const RETRY_MS = 3000;
/** When each light last got a frame. */
const framesAt = new Map<string, number>();
/** Frames came this recently: the light is streaming. */
const STREAMING_MS = 3000;
let note: (level: 'info' | 'warn', msg: string) => void = () => {};
/** Where what happens to ESPHome lights is logged (the app's log). */
export function onEsphomeNote(fn: typeof note) {
  note = fn;
}
const nameOf = (ep: Endpoint) => (ep as { name?: string }).name ?? ep.host;
/** In raw mode now: said once, after readying it failed (see stream). */
function ready(ep: Endpoint, key: string) {
  const w = readying.get(key);
  if (!w?.failed) return;
  w.failed = false;
  note('info', `"${nameOf(ep)}" is in its raw DDP mode now`);
}
/** Lights switched off from DDP mode a moment ago: off, whatever their select still says. */
const offUntil = new Map<string, number>();
let out: RealtimeOut | null = null;

const levelOf = (r: Raw, now = Date.now()) => r.from + (r.to - r.from) * Math.min(1, (now - r.at) / FADE_MS);

/** The light's first LED as it shows at its level now. */
function scaled(r: Raw, rgb: ArrayLike<number>, now = Date.now()): Uint8Array {
  const k = levelOf(r, now) / 255;
  return new Uint8Array([Math.round(rgb[0] * k), Math.round(rgb[1] * k), Math.round(rgb[2] * k)]);
}

/** Fades the light to `to`; `off`: then switches its DDP mode off. */
function fade(r: Raw, to: number, off = false) {
  const now = Date.now();
  r.from = levelOf(r, now);
  r.at = now;
  r.to = to;
  r.off = off;
  if (r.timer) return;
  // The frames that come go out at the level of the moment; the last one, again and again, while none comes.
  r.timer = setInterval(() => {
    const t = Date.now();
    // Frames still coming carry the fade themselves: none in between, which would only add traffic.
    if (r.frame && t - r.frameAt > FADE_STEP_MS * 1.5) (out ??= new RealtimeOut()).sendDdp(r.ep.host, r.port, scaled(r, r.frame, t));
    if (t - r.at < FADE_MS) return;
    clearInterval(r.timer!);
    r.timer = null;
    if (r.off) void leaveRaw(r);
  }, FADE_STEP_MS);
  r.timer.unref?.();
}

/** Ends raw mode (a fade out ended): DDP mode off, so the bulb shows its light, which is off. */
async function leaveRaw(r: Raw) {
  const key = baseUrl(r.ep);
  if (raws.get(key) !== r) return;
  raws.delete(key);
  await ddpModeOff(r.ep);
}

/** Switches the bulb's DDP mode off (its select to "None"): with its light off, it is off. */
async function ddpModeOff(ep: Endpoint) {
  offUntil.set(baseUrl(ep), Date.now() + 5000);
  const d = await discover(ep);
  const sel = d.ok ? d.data.ddpSelect : null;
  const none = d.ok ? noneOption(d.data) : null;
  if (!sel || !none) return;
  const res = await post(ep, sel.path, 'set', { option: none });
  if (res.ok) sel.value = none;
}

/** The select's option that is not DDP mode (KAUF: "None"). */
function noneOption(d: Discovered): string | null {
  const sel = d.ddpSelect;
  if (!sel) return null;
  const others = (sel.options ?? ['None']).filter((o) => o !== sel.option);
  return others.find((o) => /^none$/i.test(o)) ?? others[0] ?? null;
}

/**
 * A frame for an ESPHome light, from the sender (see LightSender.send): in raw mode, at the
 * light's level. It is noted, so a fade has it to show while no frame comes.
 */
export function frameFor(ep: Endpoint, rgb: Uint8Array): Uint8Array {
  const key = baseUrl(ep);
  const now = Date.now();
  framesAt.set(key, now);
  const r = raws.get(key);
  if (!r) {
    // A KAUF light that gets frames and is not in raw mode (readying it failed, as a busy bulb
    // drops requests, or its light was switched on since): readied again, now and then, while
    // frames come. Otherwise it scales each frame to its own brightness. Not just after it was
    // switched off (its last frames may still come).
    const w = readying.get(key);
    const ready = found.get(key)?.ddpSelect && (offUntil.get(key) ?? 0) <= now && (!w || (!w.trying && now - w.at > RETRY_MS));
    if (ready) void esphome.stream(ep);
    return rgb;
  }
  if (rgb.length < 3) return rgb;
  r.frame = [rgb[0], rgb[1], rgb[2]];
  r.frameAt = Date.now();
  return scaled(r, rgb);
}

/** The light's power as the site counts it (see Raw). */
function powerOf(ep: Endpoint, s: LightState, d: Discovered | null): PowerState | null {
  if (typeof s?.state !== 'string') return null;
  const key = baseUrl(ep);
  const on = s.state.toUpperCase() === 'ON';
  const bri = Math.max(1, Math.min(255, Math.round(s.brightness ?? 255)));
  const r = raws.get(key);
  if (on) {
    // Just after raw mode began, the report is from before its light went off.
    if (r && Date.now() - r.since < 3000) return { on: !r.off, bri: r.bri };
    // Frames still come: switching its light off did not take (a busy bulb drops requests).
    // Again, or the bulb scales them to its own brightness.
    if (r && Date.now() - r.frameAt < 3000 && d?.light) {
      r.since = Date.now();
      void post(ep, d.light.path, 'turn_off', { transition: 0 });
      return { on: !r.off, bri: r.bri };
    }
    // Switched on somewhere else, with no frames: it shows its own light again.
    if (r) {
      stopRaw(key);
      note('info', `"${nameOf(ep)}" was switched on outside this app: it shows its own light (DDP frames are scaled to it until the next stream)`);
    }
    return { on, bri };
  }
  if (r) return { on: !r.off, bri: r.bri };
  if ((offUntil.get(key) ?? 0) > Date.now()) return { on: false, bri };
  // Frames come, and it is being readied for them (see frameFor): on, not switched off somewhere else.
  if (d?.ddpSelect && Date.now() - (framesAt.get(key) ?? 0) < STREAMING_MS) return { on: true, bri };
  // In its DDP mode with its light off: raw mode from before (the site restarted, say).
  const sel = d?.ddpSelect;
  if (sel && sel.value === sel.option) {
    raws.set(key, { ep, port: d!.ddpPort ?? ESPHOME_DDP_PORT, frame: null, frameAt: 0, from: bri, at: 0, to: bri, off: false, bri, since: Date.now(), timer: null });
    // Readying it seemed to fail (a lost answer), but the bulb took it.
    ready(ep, key);
    return { on: true, bri };
  }
  return { on: false, bri };
}

function stopRaw(key: string) {
  const r = raws.get(key);
  if (r?.timer) clearInterval(r.timer);
  raws.delete(key);
}

/** A POST to one of the device's entities (ESPHome takes the values in the query). */
function post(ep: Endpoint, path: string, action: string, query: Record<string, string | number> = {}, timeoutMs = 2000) {
  const q = new URLSearchParams(Object.entries(query).map(([k, v]) => [k, String(v)])).toString();
  return requestJson(`${baseUrl(ep)}/${path}/${action}${q ? `?${q}` : ''}`, { method: 'POST', timeoutMs });
}

async function lightPath(ep: Endpoint): Promise<FetchResult<string>> {
  const d = await discover(ep);
  return d.ok ? { ok: true, status: d.status, data: d.data.light!.path } : d;
}

/** Reads the DDP select's value now (it can change on the bulb's own page). */
async function readSelect(ep: Endpoint, d: Discovered, timeoutMs: number) {
  const sel = d.ddpSelect;
  if (!sel) return;
  const r = await requestJson<{ value?: string; state?: string }>(`${baseUrl(ep)}/${sel.path}`, { timeoutMs });
  if (r.ok && r.data && typeof r.data === 'object') sel.value = typeof r.data.value === 'string' ? r.data.value : typeof r.data.state === 'string' ? r.data.state : sel.value;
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

  async powerState(ep: Endpoint, timeoutMs = 1500): Promise<FetchResult<PowerState | null>> {
    const d = await discover(ep);
    if (!d.ok) return d;
    const s = await esphome.lightState(ep, timeoutMs);
    if (!s.ok) return s;
    // Its light off: on only in raw mode, which the site knows of unless it restarted.
    if (s.data?.state?.toUpperCase() !== 'ON' && !raws.has(baseUrl(ep))) await readSelect(ep, d.data, timeoutMs);
    return done(powerOf(ep, s.data, d.data));
  },

  async infoAndPower(ep: Endpoint, timeoutMs = 1500): Promise<FetchResult<{ info: DeviceInfo; power: PowerState | null }>> {
    const d = await discover(ep);
    if (!d.ok) return d;
    const p = await esphome.powerState(ep, timeoutMs);
    return p.ok ? done({ info: infoOf(d.data), power: p.data }) : p;
  },

  async state(ep: Endpoint, timeoutMs = 1500): Promise<FetchResult<{ on?: boolean }>> {
    const p = await esphome.powerState(ep, timeoutMs);
    return p.ok ? done({ on: p.data?.on }) : p;
  },

  /**
   * Whether the light takes DDP frames now: its DDP mode is on (KAUF's select, or the light's DDP
   * effect). A light with neither (an ESPHome light that always listens) is taken at its word.
   */
  async live(ep: Endpoint, timeoutMs = 1500): Promise<FetchResult<boolean>> {
    const d = await discover(ep);
    if (!d.ok) return d;
    // The select's value as it is now: one small request (the event stream is a heavy one for a bulb).
    if (d.data.ddpSelect) {
      await readSelect(ep, d.data, timeoutMs);
      return done(d.data.ddpSelect.value === d.data.ddpSelect.option);
    }
    if (d.data.ddpEffect) {
      const s = await esphome.lightState(ep, timeoutMs);
      return s.ok ? done(s.data.effect === d.data.ddpEffect) : s;
    }
    return done(true);
  },

  /**
   * Readies the light for frames, switched on if it is off. KAUF's: its DDP mode on, and its
   * light off, for raw mode (see Raw), at the light's brightness; from off, it fades in. Others:
   * the light's DDP effect, or the light on.
   */
  async stream(ep: Endpoint): Promise<FetchResult<unknown>> {
    const key = baseUrl(ep);
    const w = readying.get(key) ?? { at: 0, trying: false, failed: false };
    readying.set(key, w);
    w.at = Date.now();
    w.trying = true;
    let r: FetchResult<unknown>;
    try {
      r = await esphome.readyForFrames(ep);
    } finally {
      w.trying = false;
    }
    // A light with a DDP select that is not in raw mode now is tried again while frames come (see frameFor).
    const failed = !r.ok || (!!found.get(key)?.ddpSelect && !raws.has(key));
    if (failed && !w.failed) note('warn', `"${nameOf(ep)}" did not switch to its raw DDP mode (${r.ok ? 'no answer' : r.error}): trying again every ${RETRY_MS / 1000} s while it gets frames`);
    else if (!failed) ready(ep, key);
    w.failed = failed;
    return r;
  },

  async readyForFrames(ep: Endpoint): Promise<FetchResult<unknown>> {
    const d = await discover(ep);
    if (!d.ok) return d;
    const key = baseUrl(ep);
    const sel = d.data.ddpSelect;
    const s = await esphome.lightState(ep);
    if (!s.ok) return s;
    const lit = s.data?.state?.toUpperCase() === 'ON';
    const bri = Math.max(1, Math.min(255, Math.round(s.data?.brightness ?? 255)));
    if (sel) {
      if (!lit) await readSelect(ep, d.data, 1500);
      const r = raws.get(key);
      if (r) {
        // Fading out: back to its level.
        if (r.off) fade(r, r.bri);
      } else {
        const wasOn = lit || sel.value === sel.option;
        const raw: Raw = { ep, port: d.data.ddpPort ?? ESPHOME_DDP_PORT, frame: null, frameAt: 0, from: wasOn ? bri : 0, at: Date.now(), to: bri, off: false, bri, since: Date.now(), timer: null };
        raws.set(key, raw);
        offUntil.delete(key);
        if (!wasOn) fade(raw, bri);
      }
      // Set every time: the bulb takes it only as it is set (a bulb just restarted shows it, but may not be in it).
      const m = await post(ep, sel.path, 'set', { option: sel.option });
      if (!m.ok) {
        // Not in its DDP mode: no raw mode yet (see frameFor, which tries again).
        stopRaw(key);
        return m;
      }
      sel.value = sel.option;
      if (!lit) return done(null);
      const off = await post(ep, d.data.light!.path, 'turn_off', { transition: 0 });
      if (!off.ok) stopRaw(key);
      return off;
    }
    if (d.data.ddpEffect) return post(ep, d.data.light!.path, 'turn_on', { effect: d.data.ddpEffect });
    if (!lit) return post(ep, d.data.light!.path, 'turn_on', { transition: FADE_S });
    return done(null);
  },

  /**
   * Does what a WLED state change asks of a light: on and off, brightness, a color (a segment's
   * first color, or the first LED of an HTTP frame). In raw mode (see Raw) on, off and brightness
   * are fades of the frames, and a color ends it. WLED's real-time override (lor) needs nothing:
   * the light keeps the last frame. Presets and restarts are not for it.
   */
  async setState(ep: Endpoint, st: Record<string, any>, timeoutMs = 2000): Promise<FetchResult<unknown>> {
    if (st.ps != null) return { ok: false, status: 400, error: 'An ESPHome light has no WLED presets' };
    if (st.rb) return { ok: false, status: 400, error: 'Restart an ESPHome light from its own page' };
    const p = await lightPath(ep);
    if (!p.ok) return p;
    const key = baseUrl(ep);
    const rgb = colorOf(st);
    const bri = typeof st.bri === 'number' && st.bri > 0 ? Math.min(255, Math.round(st.bri)) : null;
    const r = raws.get(key);
    if (r && !rgb) {
      if (st.on === false) fade(r, 0, true);
      else if (bri != null || r.off) fade(r, (r.bri = bri ?? r.bri));
      return done(null);
    }
    if (st.on === false) {
      const res = await post(ep, p.data, 'turn_off', { transition: FADE_S }, timeoutMs);
      // In its DDP mode, its light off would count as on (raw mode): the mode goes off after the fade.
      const d = await discover(ep);
      if (res.ok && d.ok && d.data.ddpSelect && d.data.ddpSelect.value !== noneOption(d.data)) {
        offUntil.set(key, Date.now() + FADE_MS + 5000);
        // Unless it streams again meanwhile.
        setTimeout(() => void (raws.has(key) || ddpModeOff(ep)), FADE_MS + 100).unref?.();
      }
      return res;
    }
    const query: Record<string, number> = {};
    if (bri != null) query.brightness = bri;
    if (rgb) Object.assign(query, { r: rgb[0], g: rgb[1], b: rgb[2] });
    // Nothing for the light (WLED's real-time override, lor): nothing is sent.
    if (st.on !== true && !Object.keys(query).length) return done(null);
    // A color ends raw mode: the light shows it (on).
    if (r) stopRaw(key);
    // An HTTP frame: no fade between frames. Anything else fades, as WLED does.
    query.transition = Array.isArray(st.seg?.i) ? 0 : FADE_S;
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
