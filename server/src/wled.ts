import type { DeviceInfo, DeviceKind, DevicePreset } from '../../shared/types.ts';
import net from 'node:net';
import { presetLook } from './presetLook.ts';
import { esphome } from './esphome.ts';

export interface Endpoint {
  host: string;
  port: number;
  /** What answers at the address: a WLED controller (the default) or an ESPHome light that takes DDP (see esphome.ts). */
  kind?: DeviceKind;
}

/** An ESPHome light: the client below hands its calls to esphome.ts. */
const isEsphome = (ep: Endpoint) => ep.kind === 'esphome';
/** For what an ESPHome light does not have (WLED's settings, presets): an answer that says so. */
const notWled = (): FetchResult<never> => ({ ok: false, status: 400, error: 'Not a WLED device (an ESPHome light)' });

export type FetchResult<T> = { ok: true; status: number; data: T } | { ok: false; status: number; error: string };

/** A device's power and master brightness (1 to 255; when off, the level it comes back on at). */
export interface PowerState {
  on: boolean;
  bri: number;
}

/**
 * When this app last told each device to change its state (by base URL). A change the device
 * reports with no such request around it was made somewhere else: WLED's own app, a button,
 * one of its timers (see Lights.observe).
 */
const writes = new Map<string, number>();

/** When this app last sent the device a state change (Date.now()), or 0. */
export function lastWrite(ep: Endpoint): number {
  return writes.get(baseUrl(ep)) ?? 0;
}

function noteWrite(url: string, method: string) {
  if (method === 'GET') return;
  // WLED's state, or an ESPHome light's turn_on/turn_off/set (see esphome.ts).
  const m = /^(.*)\/json(?:\/state|\/si)?$/.exec(url) ?? /^(https?:\/\/[^/]+)\/(?:light|select)\/.*\/(?:turn_on|turn_off|set)(?:\?.*)?$/.exec(url);
  if (m) writes.set(m[1], Date.now());
}

/** The power and brightness in a WLED state object, or null when it has none. */
export function pickPower(st: any): PowerState | null {
  return typeof st?.on === 'boolean' && typeof st?.bri === 'number' ? { on: st.on, bri: st.bri } : null;
}

export function normalizeHost(host: string): string {
  return String(host || '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/.*$/, '');
}

/**
 * A device's address, as an admin typed it (see normalizeHost), checked: an IP address or a host
 * name, and nothing else (no port, path or query hidden in it: the port has its own field). The
 * brackets around an IPv6 address are taken off. Null: not an address.
 */
export function deviceHost(host: string): string | null {
  const h = normalizeHost(host).replace(/^\[(.*)\]$/, '$1');
  if (net.isIP(h)) return h;
  return /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$/.test(h) ? h : null;
}

export function baseUrl({ host, port }: Endpoint): string {
  // Not an address (saved before addresses were checked): it goes nowhere.
  const h = deviceHost(host) ?? 'invalid.';
  const bracketed = h.includes(':') ? `[${h}]` : h;
  return port && port !== 80 ? `http://${bracketed}:${port}` : `http://${bracketed}`;
}

export async function requestJson<T = unknown>(
  url: string,
  { method = 'GET', body, timeoutMs = 1500 }: { method?: string; body?: unknown; timeoutMs?: number } = {}
): Promise<FetchResult<T>> {
  noteWrite(url, method);
  try {
    const res = await fetch(url, {
      method,
      headers: body ? { 'Content-Type': 'application/json' } : undefined,
      body: body ? JSON.stringify(body) : undefined,
      // A device answers itself: it is not sent on somewhere else.
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs)
    });
    const text = await res.text();
    // The device has the change now: what it reports from here on may come from it.
    noteWrite(url, method);
    if (!res.ok) return { ok: false, status: res.status, error: `HTTP ${res.status}` };
    try {
      return { ok: true, status: res.status, data: (text ? JSON.parse(text) : null) as T };
    } catch {
      return { ok: false, status: res.status, error: 'Response is not JSON' };
    }
  } catch (e) {
    const name = (e as Error)?.name;
    return { ok: false, status: 0, error: name === 'TimeoutError' || name === 'AbortError' ? 'Timed out' : 'Unreachable' };
  }
}

/** A text answer (WLED's settings scripts are JavaScript, not JSON). */
export async function requestText(url: string, timeoutMs = 3000): Promise<FetchResult<string>> {
  try {
    const res = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(timeoutMs) });
    const text = await res.text();
    return res.ok ? { ok: true, status: res.status, data: text } : { ok: false, status: res.status, error: `HTTP ${res.status}` };
  } catch (e) {
    const name = (e as Error)?.name;
    return { ok: false, status: 0, error: name === 'TimeoutError' || name === 'AbortError' ? 'Timed out' : 'Unreachable' };
  }
}

export function isWledInfo(data: unknown): data is DeviceInfo {
  if (!data || typeof data !== 'object') return false;
  const d = data as Record<string, unknown>;
  return typeof d.ver === 'string' || (typeof d.leds === 'object' && d.leds !== null && 'count' in d.leds);
}

export function pickInfo(d: any): DeviceInfo {
  return {
    ver: d?.ver,
    name: d?.name,
    mac: d?.mac,
    arch: d?.arch,
    leds: d?.leds ? { count: d.leds.count, ...(typeof d.leds.fps === 'number' ? { fps: d.leds.fps } : {}) } : undefined,
    wifi: d?.wifi ? { signal: d.wifi.signal } : undefined,
    udpport: typeof d?.udpport === 'number' ? d.udpport : undefined,
    ddpport: typeof d?.ddpport === 'number' ? d.ddpport : undefined
  };
}

export const wled = {
  async info(ep: Endpoint, timeoutMs = 1500): Promise<FetchResult<DeviceInfo>> {
    if (isEsphome(ep)) return esphome.info(ep, timeoutMs);
    const r = await requestJson(`${baseUrl(ep)}/json/info`, { timeoutMs });
    if (!r.ok) return r;
    if (!isWledInfo(r.data)) return { ok: false, status: r.status, error: 'Not a WLED device' };
    return { ok: true, status: r.status, data: pickInfo(r.data) };
  },

  /**
   * Info and the power state in one request (WLED's /json/si). An old WLED without it gets
   * info only.
   */
  async infoAndPower(ep: Endpoint, timeoutMs = 1500): Promise<FetchResult<{ info: DeviceInfo; power: PowerState | null }>> {
    if (isEsphome(ep)) return esphome.infoAndPower(ep, timeoutMs);
    const r = await requestJson<{ state?: unknown; info?: unknown }>(`${baseUrl(ep)}/json/si`, { timeoutMs });
    if (r.ok && isWledInfo(r.data?.info)) return { ok: true, status: r.status, data: { info: pickInfo(r.data.info), power: pickPower(r.data.state) } };
    if (!r.ok && r.status === 0) return r;
    const i = await wled.info(ep, timeoutMs);
    return i.ok ? { ...i, data: { info: i.data, power: null } } : i;
  },

  /** The LED outputs (see DeviceInfo.outputs), from the device's settings. */
  async outputs(ep: Endpoint, timeoutMs = 3000): Promise<FetchResult<NonNullable<DeviceInfo['outputs']>>> {
    // One LED, no data line (see esphome.ts infoOf).
    if (isEsphome(ep)) return { ok: true, status: 200, data: [{ len: 1, type: 43 }] };
    const r = await requestJson<{ hw?: { led?: { ins?: { len?: unknown; type?: unknown }[] } } }>(`${baseUrl(ep)}/json/cfg`, { timeoutMs });
    if (!r.ok) return r;
    const ins = r.data?.hw?.led?.ins;
    if (!Array.isArray(ins)) return { ok: false, status: r.status, error: 'No LED outputs in the settings' };
    return { ok: true, status: r.status, data: ins.filter((o) => typeof o?.len === 'number' && typeof o?.type === 'number').map((o) => ({ len: o.len as number, type: o.type as number })) };
  },

  /** The device's state (only what this app reads of it). */
  state(ep: Endpoint, timeoutMs = 1500): Promise<FetchResult<{ on?: boolean }>> {
    if (isEsphome(ep)) return esphome.state(ep, timeoutMs);
    return requestJson<{ on?: boolean }>(`${baseUrl(ep)}/json/state`, { timeoutMs });
  },
  /** Whether the device shows real-time data now (WLED's info says "live"). */
  async live(ep: Endpoint, timeoutMs = 1500): Promise<FetchResult<boolean>> {
    if (isEsphome(ep)) return esphome.live(ep, timeoutMs);
    const r = await requestJson<{ live?: boolean }>(`${baseUrl(ep)}/json/info`, { timeoutMs });
    return r.ok ? { ...r, data: !!r.data?.live } : r;
  },
  /**
   * Changes the device's state. "nn" (no notification): WLED's sync would otherwise send the
   * change to every other WLED in its sync group (on by default), and they would copy it: one
   * device switched on here switched on the rest, which the site had switched off.
   */
  /**
   * Readies the device for a real-time stream. WLED takes one at any time; an ESPHome light has
   * its DDP mode switched on (see esphome.ts stream).
   */
  stream(ep: Endpoint): Promise<FetchResult<unknown>> {
    return isEsphome(ep) ? esphome.stream(ep) : Promise.resolve({ ok: true, status: 200, data: null });
  },
  setState(ep: Endpoint, state: Record<string, unknown>, timeoutMs = 2000): Promise<FetchResult<unknown>> {
    if (isEsphome(ep)) return esphome.setState(ep, state, timeoutMs);
    return requestJson(`${baseUrl(ep)}/json/state`, { method: 'POST', body: { ...state, udpn: { nn: true } }, timeoutMs });
  },

  applyPreset(ep: Endpoint, presetId: number) {
    return wled.setState(ep, { ps: presetId });
  },

  /** Sets every segment to one solid color. WLED ignores segment ids that do not exist. */
  applyColor(ep: Endpoint, [r, g, b]: [number, number, number], bri?: number | null) {
    // frz: false unfreezes a segment that a real-time preview over HTTP left frozen.
    const seg = Array.from({ length: 16 }, (_, id) => ({ id, col: [[r, g, b]], fx: 0, frz: false }));
    return wled.setState(ep, { on: true, ...(bri ? { bri } : {}), seg });
  },

  /** Switches the device on or off; `bri` (1 to 255) also sets its brightness. */
  power(ep: Endpoint, on: boolean, bri?: number | null) {
    return wled.setState(ep, { on, ...(on && bri ? { bri } : {}) });
  },

  /** Sets the device's master brightness (1 to 255). */
  brightness(ep: Endpoint, bri: number) {
    return wled.setState(ep, { bri });
  },

  /** All of the device's settings (WLED's /json/cfg). Passwords are not in it, only their lengths. */
  async config(ep: Endpoint, timeoutMs = 5000): Promise<FetchResult<Record<string, any>>> {
    if (isEsphome(ep)) return notWled();
    const r = await requestJson<Record<string, any>>(`${baseUrl(ep)}/json/cfg`, { timeoutMs });
    if (r.ok && (!r.data || typeof r.data !== 'object' || Array.isArray(r.data))) return { ok: false, status: r.status, error: 'No settings in the answer' };
    return r;
  },

  /**
   * Changes the device's settings: WLED takes a partial config, applies it (LED outputs on its
   * next loop) and saves it. A device with a settings PIN answers 401.
   */
  saveConfig(ep: Endpoint, patch: Record<string, unknown>, timeoutMs = 8000): Promise<FetchResult<unknown>> {
    if (isEsphome(ep)) return Promise.resolve(notWled());
    return requestJson(`${baseUrl(ep)}/json/cfg`, { method: 'POST', body: patch, timeoutMs });
  },

  /** The script WLED's own LED settings page runs: the LED types and GPIO pins of this build. */
  ledSettingsScript(ep: Endpoint, timeoutMs = 5000): Promise<FetchResult<string>> {
    if (isEsphome(ep)) return Promise.resolve(notWled());
    return requestText(`${baseUrl(ep)}/settings/s.js?p=2`, timeoutMs);
  },

  /** The whole of /json/info. */
  rawInfo(ep: Endpoint, timeoutMs = 3000): Promise<FetchResult<Record<string, unknown>>> {
    if (isEsphome(ep)) return Promise.resolve(notWled());
    return requestJson<Record<string, unknown>>(`${baseUrl(ep)}/json/info`, { timeoutMs });
  },

  /** Restarts the device. */
  restart(ep: Endpoint) {
    return wled.setState(ep, { rb: true });
  },

  async presets(ep: Endpoint): Promise<FetchResult<DevicePreset[]>> {
    // An ESPHome light has no presets of its own: scenes give it colors (see Lights).
    if (isEsphome(ep)) return { ok: true, status: 200, data: [] };
    const r = await requestJson<Record<string, any>>(`${baseUrl(ep)}/presets.json`, { timeoutMs: 3000 });
    if (!r.ok) return r;
    return { ok: true, status: r.status, data: parsePresets(r.data) };
  }
};

export function parsePresets(json: Record<string, any> | null): DevicePreset[] {
  const out: DevicePreset[] = [];
  for (const [key, value] of Object.entries(json ?? {})) {
    const id = Number(key);
    if (!Number.isInteger(id) || id < 1) continue; // "0" is WLED's placeholder entry
    const name = value && typeof value === 'object' ? String(value.n ?? '').trim() : '';
    out.push({ id, name: name || `Preset ${id}`, ...presetLook(id, json ?? {}) });
  }
  return out.sort((a, b) => a.id - b.id);
}

