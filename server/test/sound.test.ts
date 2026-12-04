import { afterEach, describe, expect, it, vi } from 'vitest';
import http from 'node:http';
import { WebSocket } from 'ws';
import { buildStage, sampleLayout, type Layout } from '../../shared/layout.ts';
import { cleanSound, cleanSoundTuning, DEFAULT_SOUND_TUNING, SOUND_BANDS, type SoundSample, type SoundTuning } from '../../shared/sound.ts';
import { GameHost } from '../src/game/host.ts';
import { soundGame } from '../src/game/sound.ts';
import { Yard } from '../src/game/kit.ts';
import { Gauge, SoundMeter, voicePitch } from '../../web/src/lib/soundMeter.ts';
import { seedRandom, setup } from './harness.ts';

afterEach(() => vi.restoreAllMocks());

/** The game, and the LEDs nearest the middle of the lights and farthest from it. */
function visualizer(layout: Layout = sampleLayout()) {
  const s = setup(soundGame, layout);
  const pos = s.stage.positions;
  const lit = Array.from(new Yard(s.stage).lit);
  const xs = lit.map((i) => pos[i * 2]);
  const ys = lit.map((i) => pos[i * 2 + 1]);
  const cx = (Math.min(...xs) + Math.max(...xs)) / 2;
  const cy = (Math.min(...ys) + Math.max(...ys)) / 2;
  const d = (i: number) => Math.hypot(pos[i * 2] - cx, pos[i * 2 + 1] - cy);
  const near = Math.min(...lit.map(d));
  const far = Math.max(...lit.map(d));
  /** The LEDs from `lo` to `hi` of the way from the nearest to the middle to the farthest. */
  const ring = (lo: number, hi: number) => lit.filter((i) => d(i) >= near + lo * (far - near) && d(i) < near + hi * (far - near));
  return { ...s, middle: ring(0, 0.2), edge: ring(0.8, 1.01), ring };
}

/** The phone keeps sending this, 30 times a second, for `seconds`, while the game runs. */
function hear(v: ReturnType<typeof visualizer>, sample: Partial<SoundSample>, seconds: number) {
  for (let k = 0; k < Math.round(seconds * 30); k++) {
    v.game.sound({ level: 0, bass: 0, treble: 0, bands: Array(SOUND_BANDS).fill(sample.level ?? 0), beat: false, ...sample });
    v.run(1 / 30);
  }
}

const brightness = (data: Float32Array, i: number) => data[i * 3] + data[i * 3 + 1] + data[i * 3 + 2];
const mean = (data: Float32Array, leds: number[]) => leds.reduce((s, i) => s + brightness(data, i), 0) / leds.length;
/** The share of LEDs lit well over the glow under it all. */
const share = (data: Float32Array, leds: number[], over = 0.25) => leds.filter((i) => brightness(data, i) > over).length / leds.length;

describe('Sound Waves', () => {
  it('pours the sound out of the middle: the middle lights at once, the edges only later', () => {
    seedRandom(1);
    const v = visualizer();
    expect(v.middle.length).toBeGreaterThan(5);
    expect(v.edge.length).toBeGreaterThan(5);
    // Low sound: it rolls out slowly.
    hear(v, { level: 0, pitch: 0 }, 2);
    hear(v, { level: 1, bass: 1, beat: true, pitch: 0 }, 0.1);
    hear(v, { level: 1, pitch: 0 }, 0.1);
    const now = v.frame.data.slice();
    expect(mean(now, v.middle)).toBeGreaterThan(0.5);
    expect(share(now, v.edge)).toBeLessThan(0.05);
    // The sound stops: a moment later the middle has gone quiet, and the wave reaches the edges.
    hear(v, { level: 0, pitch: 0 }, 1.2);
    const later = v.frame.data.slice();
    expect(mean(later, v.middle)).toBeLessThan(mean(now, v.middle) * 0.3);
    expect(share(later, v.edge)).toBeGreaterThan(0.05);
  });

  it('breaks up into glitter on its way out: the middle is whole, the edges sparkle here and there', () => {
    seedRandom(2);
    const v = visualizer();
    // Steady music with a beat twice a second.
    for (let k = 0; k < 8; k++) {
      hear(v, { level: 0.9, bass: 0.9, treble: 0.7, beat: true }, 1 / 30);
      hear(v, { level: 0.6, bass: 0.3, treble: 0.6 }, 0.5 - 1 / 30);
    }
    const middle: number[] = [];
    const edge: number[] = [];
    for (let k = 0; k < 20; k++) {
      hear(v, { level: 0.7, treble: 0.6 }, 1 / 30);
      middle.push(share(v.frame.data, v.middle, 0.15));
      edge.push(share(v.frame.data, v.edge, 0.15));
    }
    const avg = (a: number[]) => a.reduce((s, x) => s + x, 0) / a.length;
    expect(avg(middle)).toBeGreaterThan(0.9);
    // Glitter: some of the edge's LEDs at a time, never all of them, and different ones each moment.
    expect(avg(edge)).toBeGreaterThan(0.05);
    expect(avg(edge)).toBeLessThan(0.7);
    const lit = (i: number) => brightness(v.frame.data, i) > 0.15;
    const before = v.edge.filter(lit);
    hear(v, { level: 0.7, treble: 0.6 }, 0.4);
    const after = new Set(v.edge.filter(lit));
    expect(before.filter((i) => after.has(i)).length).toBeLessThan(before.length);
  });

  it('colors the wave by the pitch and brightens it with the volume, pale only near clipping', () => {
    seedRandom(3);
    const low = [1, 0.9, 0.4, 0.1, 0, 0, 0, 0];
    const high = [...low].reverse();
    const play = (level: number, bands: number[]) => {
      const v = visualizer();
      hear(v, { level, bands }, 1.5);
      const [r, g, b] = [0, 1, 2].map((c) => v.middle.reduce((s, i) => s + v.frame.data[i * 3 + c], 0) / v.middle.length);
      return { r, g, b, sum: r + g + b, white: Math.min(r, g, b) / Math.max(r, g, b) };
    };
    // The bass is red, the treble blue.
    const bass = play(0.6, low);
    const treble = play(0.6, high);
    expect(bass.r).toBeGreaterThan(bass.b * 3);
    expect(treble.b).toBeGreaterThan(treble.r * 3);
    // At a normal volume the colors are full; louder is brighter, and near clipping runs to white.
    const soft = play(0.3, low);
    const loud = play(0.9, low);
    const clipping = play(1, low);
    expect(bass.white).toBeLessThan(0.2);
    expect(bass.sum).toBeGreaterThan(soft.sum * 1.4);
    expect(loud.sum).toBeGreaterThan(bass.sum);
    // White is hard to reach: loud music keeps its color, and even clipping only turns pale.
    expect(loud.white).toBeLessThan(0.2);
    expect(clipping.white).toBeGreaterThan(0.5);
    expect(clipping.white).toBeLessThan(0.85);
    // The phone's pitch, in the voice's range, picks the color: low red, high blue.
    const sung = (pitch: number) => {
      const v = visualizer();
      hear(v, { level: 0.6, pitch }, 1.5);
      const [r, , b] = [0, 1, 2].map((c) => v.middle.reduce((s, i) => s + v.frame.data[i * 3 + c], 0));
      return { r, b };
    };
    expect(sung(0).r).toBeGreaterThan(sung(0).b * 3);
    expect(sung(1).b).toBeGreaterThan(sung(1).r * 3);
  });

  it('sends high sound out faster, in narrow rings; low sound slower, as a broad swell', () => {
    /** How far out a short burst at a pitch has got after `after` seconds: the share of the way to the farthest LEDs, where it is brightest. */
    const front = (pitch: number, after: number) => {
      seedRandom(6);
      const v = visualizer();
      hear(v, { level: 0, pitch }, 2);
      hear(v, { level: 1, pitch }, 0.1);
      hear(v, { level: 0, pitch }, after);
      let best = -1;
      let at = 0;
      for (let q = 0; q < 10; q++) {
        const leds = v.ring(q / 10, (q + 1) / 10);
        if (leds.length && mean(v.frame.data, leds) > best) [best, at] = [mean(v.frame.data, leds), q / 10];
      }
      return at;
    };
    expect(front(1, 0.25)).toBeGreaterThan(front(0, 0.25) + 0.15);
    /** A steady tone at a pitch: how much the brightness rises and falls from the middle out (brightest over dimmest). */
    const rings = (pitch: number) => {
      seedRandom(7);
      const v = visualizer();
      hear(v, { level: 0.7, pitch }, 2);
      const steps = 16;
      const b = Array.from({ length: steps }, (_, q) => v.ring((q / steps) * 0.4, ((q + 1) / steps) * 0.4)).filter((leds) => leds.length).map((leds) => mean(v.frame.data, leds));
      return Math.max(...b) / Math.min(...b);
    };
    expect(rings(0)).toBeLessThan(1.6);
    expect(rings(1)).toBeGreaterThan(4);
  });

  it('shows the small changes: a level that wavers a little makes the wave pulse', () => {
    seedRandom(5);
    const v = visualizer();
    hear(v, { level: 0.55 }, 2);
    const seen: number[] = [];
    for (let k = 0; k < 60; k++) {
      // The volume wavers by a tenth, four times a second.
      hear(v, { level: k % 8 < 4 ? 0.5 : 0.6 }, 1 / 30);
      seen.push(mean(v.frame.data, v.middle));
    }
    const lo = Math.min(...seen);
    const hi = Math.max(...seen);
    expect(hi / lo).toBeGreaterThan(1.4);
  });

  it('never leaves the yard dark, and ripples on its own until it hears something', () => {
    seedRandom(4);
    const v = visualizer();
    const lit = v.ring(0, 1.01);
    let brightest = 0;
    for (let k = 0; k < 120; k++) {
      v.run(1 / 30);
      expect(lit.every((i) => brightness(v.frame.data, i) > 0.02)).toBe(true);
      brightest = Math.max(brightest, mean(v.frame.data, v.middle));
    }
    expect(brightest).toBeGreaterThan(0.15);
    expect(v.game.status()).toMatchObject({ phase: 'listen', sound: { hearing: false } });
    hear(v, { level: 0.5 }, 0.2);
    expect(v.game.status()).toMatchObject({ sound: { hearing: true } });
  });

  it('takes only sound messages that make sense', () => {
    const good = { level: 0.5, bass: 0.2, treble: 1, bands: [1, 0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3], beat: true };
    expect(cleanSound(good)).toEqual(good);
    expect(cleanSound({ ...good, level: 7 })).toMatchObject({ level: 1 });
    expect(cleanSound({ ...good, beat: 'yes' })).toMatchObject({ beat: false });
    expect(cleanSound({ ...good, level: 'loud' })).toBeNull();
    expect(cleanSound({ ...good, bass: Number.NaN })).toBeNull();
    expect(cleanSound({ level: 0.5 })).toBeNull();
    expect(cleanSound({ ...good, bands: [1, 2] })).toBeNull();
    expect(cleanSound({ ...good, bands: [...good.bands.slice(1), 'x'] })).toBeNull();
    expect(cleanSound(null)).toBeNull();
  });

  it('gets the sound from the phone with the turn through the game host', async () => {
    const server = http.createServer();
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const port = (server.address() as { port: number }).port;
    const host = new GameHost(sampleLayout(), () => {});
    host.attach(server, '/api/play');
    const ws = new WebSocket(`ws://127.0.0.1:${port}/api/play`);
    let status: Record<string, unknown> | null = null;
    ws.on('message', (data, isBinary) => {
      if (isBinary) return;
      const m = JSON.parse(String(data));
      if (m.type === 'status') status = m.status;
    });
    await new Promise((r) => ws.on('open', r));
    ws.send(JSON.stringify({ type: 'start', game: 'sound' }));
    await new Promise((r) => setTimeout(r, 80));
    expect(status).toMatchObject({ game: 'sound', sound: { visual: 'ripple', hearing: false, tuning: DEFAULT_SOUND_TUNING } });
    // The admin changes how the volume counts: the phone hears of it at once.
    host.setSoundTuning({ auto: true, sensitivity: 40 });
    await new Promise((r) => setTimeout(r, 80));
    expect(status).toMatchObject({ sound: { tuning: { auto: true } } });
    const bands = Array(SOUND_BANDS).fill(0.5);
    ws.send(JSON.stringify({ type: 'sound', level: 'loud', bass: 0, treble: 0, bands, beat: false }));
    await new Promise((r) => setTimeout(r, 80));
    expect(status).toMatchObject({ sound: { hearing: false } });
    ws.send(JSON.stringify({ type: 'sound', level: 0.8, bass: 0.5, treble: 0.3, bands, beat: true }));
    await new Promise((r) => setTimeout(r, 150));
    expect(status).toMatchObject({ sound: { hearing: true } });
    ws.send(JSON.stringify({ type: 'setting', id: 'visual', value: 'lasers' }));
    ws.send(JSON.stringify({ type: 'setting', id: 'visual', value: 'disco' }));
    await new Promise((r) => setTimeout(r, 80));
    expect(status).toMatchObject({ sound: { visual: 'lasers', playing: 'lasers' } });
    ws.close();
    host.stop();
    server.close();
  });
});

/** A yard with a band: a roof of eight segments, three bushes, two trees and a sunrise. */
function bandYard(): Layout {
  const l = sampleLayout();
  l.fixtures[0] = { ...l.fixtures[0], pixels: 600, points: [200, 420, 560, 700, 800, 900, 1040, 1180, 1400].map((x, i) => ({ x, y: i % 2 ? 330 : 470 })) };
  const base = { deviceId: null, startPixel: 0, reversed: false };
  l.fixtures.push(
    { ...base, id: 'tree-l', name: 'Left tree', kind: 'tree', points: [{ x: 110, y: 820, z: 120 }], radius: 60, height: 300, pattern: 'spiral', turns: 8, pixels: 200 },
    { ...base, id: 'tree-r', name: 'Right tree', kind: 'tree', points: [{ x: 1490, y: 820, z: 120 }], radius: 60, height: 300, pattern: 'spiral', turns: 8, pixels: 200 },
    { ...base, id: 'sun', name: 'Sunrise', kind: 'semicircle', points: [{ x: 1000, y: 820, z: 200 }], radius: 110, strands: 8, pixels: 150 }
  );
  return l;
}

/** Music: a beat every half second, louder on it, with a spectrum that leans to the bass. */
function groove(v: ReturnType<typeof visualizer>, seconds: number, from = 0, loud = 0.75) {
  for (let k = 0; k < Math.round(seconds * 30); k++) {
    const t = from + k / 30;
    const on = t % 0.5 < 1 / 30;
    const level = loud + (t % 0.5 < 0.1 ? 0.2 : 0) * loud;
    v.game.sound({ level, bass: on ? 0.9 : 0.4, treble: 0.5, bands: Array.from({ length: SOUND_BANDS }, (_, b) => level * (1 - b * 0.07)), beat: on });
    v.run(1 / 30);
  }
}

const LOOK_IDS = ['ripple', 'spectrum', 'fountains', 'lasers', 'aurora'] as const;

describe('Sound Waves looks', () => {
  /** A look playing the groove for a few seconds, on the band's yard. */
  function playing(look: string, seconds = 4, loud = 0.75) {
    const v = visualizer(bandYard());
    v.game.setting!('visual', look);
    groove(v, seconds, 0, loud);
    return v;
  }
  const lit = (v: ReturnType<typeof visualizer>) => v.ring(0, 1.01);
  const part = (v: ReturnType<typeof visualizer>, id: string) => {
    const f = v.stage.fixtures.find((x) => x.id === id)!;
    return Array.from({ length: f.count }, (_, j) => f.offset + j);
  };

  it('every look lights up the yard with the music, and each one looks unlike the others', () => {
    seedRandom(5);
    const frames = LOOK_IDS.map((id) => {
      const v = playing(id);
      const all = lit(v);
      // A fair part of the yard is lit, but not all of it flat.
      expect(share(v.frame.data, all, 0.2), id).toBeGreaterThan(0.05);
      expect(v.game.status()).toMatchObject({ sound: { visual: id, playing: id } });
      return { id, data: v.frame.data.slice(), all };
    });
    // Each two looks differ: compare where they put their light (correlation of brightness).
    const corr = (a: Float32Array, b: Float32Array, leds: number[]) => {
      const x = leds.map((i) => brightness(a, i));
      const y = leds.map((i) => brightness(b, i));
      const mx = x.reduce((s, v) => s + v, 0) / x.length;
      const my = y.reduce((s, v) => s + v, 0) / y.length;
      let sxy = 0;
      let sxx = 0;
      let syy = 0;
      for (let k = 0; k < x.length; k++) {
        sxy += (x[k] - mx) * (y[k] - my);
        sxx += (x[k] - mx) ** 2;
        syy += (y[k] - my) ** 2;
      }
      return sxy / Math.sqrt(sxx * syy + 1e-12);
    };
    for (let a = 0; a < frames.length; a++)
      for (let b = a + 1; b < frames.length; b++) expect(Math.abs(corr(frames[a].data, frames[b].data, frames[a].all)), `${frames[a].id} vs ${frames[b].id}`).toBeLessThan(0.6);
  });

  it('Spectrum: each object is a bar of its band, the bass in the middle, with a cap that falls back slowly', () => {
    seedRandom(6);
    const v = visualizer(bandYard());
    v.game.setting!('visual', 'spectrum');
    // Loud bass, quiet treble.
    const sample = { level: 0.8, bass: 0.9, treble: 0.1, bands: [0.95, 0.9, 0.8, 0.6, 0.4, 0.25, 0.15, 0.1], beat: false };
    for (let k = 0; k < 60; k++) {
      v.game.sound(sample);
      v.run(1 / 30);
    }
    const yard = new Yard(v.stage);
    const objects = [...yard.bushes, ...yard.trees, ...yard.decor];
    const middle = (v.stage.width || 1600) / 2;
    const byDistance = objects.sort((a, b) => Math.abs(a.x - 800) - Math.abs(b.x - 800));
    void middle;
    /** How high an object is lit: the highest share of its height lit brightly. */
    const filled = (p: (typeof objects)[number]) => {
      let top = 0;
      for (let j = 0; j < p.count; j++) if (brightness(v.frame.data, p.offset + j) > 0.45) top = Math.max(top, p.up[j]);
      return top;
    };
    const near = filled(byDistance[0]);
    const far = filled(byDistance[byDistance.length - 1]);
    expect(near).toBeGreaterThan(0.7);
    expect(far).toBeLessThan(near - 0.3);
    // Silence: the bars drop at once, and the caps hang over them a moment.
    for (let k = 0; k < 9; k++) {
      v.game.sound({ ...sample, level: 0, bands: Array(SOUND_BANDS).fill(0) });
      v.run(1 / 30);
    }
    expect(filled(byDistance[0])).toBeGreaterThan(0.5);
  });

  it('Fountains: a beat splashes along the roof; quiet music stays low in the objects', () => {
    seedRandom(7);
    const v = visualizer(bandYard());
    v.game.setting!('visual', 'fountains');
    const roof = part(v, v.stage.fixtures[0].id);
    const calm = { level: 0.4, bass: 0.2, treble: 0.3, bands: Array(SOUND_BANDS).fill(0.4), beat: false };
    let quiet = 0;
    for (let k = 0; k < 90; k++) {
      v.game.sound(calm);
      v.run(1 / 30);
      // (After Ripple, which played first, has faded out.)
      if (k > 30) quiet = Math.max(quiet, share(v.frame.data, roof, 0.3));
    }
    expect(quiet).toBeLessThan(0.02);
    v.game.sound({ ...calm, level: 1, bass: 1, beat: true });
    let splash = 0;
    for (let k = 0; k < 40; k++) {
      v.game.sound(calm);
      v.run(1 / 30);
      splash = Math.max(splash, share(v.frame.data, roof, 0.3));
    }
    expect(splash).toBeGreaterThan(0.05);
  });

  it('Lasers: a new color on every beat, and a new figure every eight', () => {
    seedRandom(8);
    const v = visualizer(bandYard());
    v.game.setting!('visual', 'lasers');
    const all = lit(v);
    /** The color of the brightest LEDs: which channel leads. */
    const hue = () => {
      const top = [...all].sort((a, b) => brightness(v.frame.data, b) - brightness(v.frame.data, a)).slice(0, 20);
      return [0, 1, 2].map((c) => top.reduce((s, i) => s + v.frame.data[i * 3 + c], 0)).map((x) => x.toFixed(0)).join();
    };
    const colors = new Set<string>();
    const shares: number[] = [];
    for (let beat = 0; beat < 6; beat++) {
      groove(v, 0.5, beat * 0.5);
      colors.add(hue());
      shares.push(share(v.frame.data, all, 0.3));
    }
    expect(colors.size).toBeGreaterThanOrEqual(4);
    // Beams: lines through the yard, never the whole of it.
    for (const s of shares) expect(s).toBeLessThan(0.6);
    expect(Math.max(...shares)).toBeGreaterThan(0.04);
  });

  it('Aurora: louder music makes the curtains reach higher', () => {
    const height = (loud: number) => {
      seedRandom(9);
      const v = playing('aurora', 3, loud);
      const pos = v.stage.positions;
      const leds = lit(v).filter((i) => brightness(v.frame.data, i) > 0.15);
      // The upper third of the lights: the roof, where only tall curtains reach.
      const high = lit(v).filter((i) => pos[i * 2 + 1] < v.stage.positions.reduce((m, y, k) => (k % 2 ? Math.min(m, y) : m), Infinity) + 180);
      return { top: mean(v.frame.data, high), count: leds.length };
    };
    const soft = height(0.25);
    const loud = height(1);
    expect(loud.count).toBeGreaterThan(soft.count * 1.3);
    expect(loud.top).toBeGreaterThan(soft.top * 1.5);
  });

  it('Mix moves on to the next look on a beat, about every half a minute', () => {
    const v = visualizer(bandYard());
    v.game.setting!('visual', 'mix');
    const seen = new Set<string>();
    for (let s = 0; s < 70; s += 2) {
      groove(v, 2, s);
      seen.add((v.game.status() as { sound: { playing: string } }).sound.playing);
    }
    expect(seen.size).toBeGreaterThanOrEqual(3);
    expect(v.game.status()).toMatchObject({ sound: { visual: 'mix' } });
  });

  it('every look plays a busy yard in well under a frame', () => {
    const big = bandYard();
    big.fixtures[0] = { ...big.fixtures[0], pixels: 1500 };
    for (const id of LOOK_IDS) {
      const v = visualizer(big);
      v.game.setting!('visual', id);
      groove(v, 1);
      const t = performance.now();
      groove(v, 2, 1);
      const perFrame = (performance.now() - t) / 120;
      expect(perFrame, id).toBeLessThan(4);
    }
    void buildStage;
  });
});

describe('The phone’s sound meter', () => {
  /** Readings 30 times a second for `seconds`, from `db(t)` (loudness; the bass a little under it). */
  function listen(meter: SoundMeter, seconds: number, db: (t: number) => number, from = 0) {
    const out: (SoundSample & { t: number })[] = [];
    for (let k = 0; k < Math.round(seconds * 30); k++) {
      const t = from + k / 30;
      out.push({ ...meter.step(db(t), db(t) - 6, db(t) - 20, [db(t) - 6, db(t) - 8, db(t) - 12, db(t) - 14, db(t) - 16, db(t) - 18, db(t) - 20, db(t) - 24], t), t });
    }
    return out;
  }

  it('reads a quiet room as nothing', () => {
    const meter = new SoundMeter();
    const room = listen(meter, 10, (t) => -70 + 2 * Math.sin(t * 7));
    expect(Math.max(...room.slice(30).map((s) => s.level))).toBe(0);
    expect(room.some((s) => s.beat)).toBe(false);
  });

  it('fills the scale with music played up, and finds its beats', () => {
    // A kick twice a second (120 bpm): 10 dB over the music for a tenth of a second.
    const song = (base: number) => (t: number) => base + (t % 0.5 < 0.1 ? 10 : 0);
    for (const base of [-45, -20]) {
      const meter = new SoundMeter();
      listen(meter, 3, () => -70);
      const music = listen(meter, 12, song(base), 3).slice(30 * 4);
      const kicks = music.filter((s) => s.t % 0.5 < 0.1);
      const between = music.filter((s) => s.t % 0.5 > 0.2);
      expect(Math.min(...kicks.map((s) => s.level))).toBeGreaterThan(0.8);
      expect(Math.max(...between.map((s) => s.level))).toBeLessThan(0.7);
      expect(Math.min(...between.map((s) => s.level))).toBeGreaterThan(0.1);
      // A beat on every kick, about 16 of them in the last 8 seconds, and none between.
      const beats = music.filter((s) => s.beat);
      expect(beats.length).toBeGreaterThanOrEqual(14);
      expect(beats.length).toBeLessThanOrEqual(17);
      expect(beats.every((s) => s.t % 0.5 < 0.1)).toBe(true);
    }
  });

  it('moves the lights less when the sound is soft', () => {
    const kick = (t: number) => (t % 0.5 < 0.1 ? 10 : 0);
    const kicks = (base: number, tuning: SoundTuning = DEFAULT_SOUND_TUNING) => {
      const meter = new SoundMeter();
      meter.tuning = tuning;
      const heard = listen(meter, 10, (t) => base + kick(t)).slice(30 * 4);
      return Math.max(...heard.filter((s) => s.t % 0.5 < 0.1).map((s) => s.level));
    };
    const loud = kicks(-30);
    // The same song, played softly: the scale does not stretch to fill it.
    expect(loud).toBeGreaterThan(0.8);
    expect(kicks(-58)).toBeLessThan(0.6);
    expect(kicks(-58)).toBeLessThan(kicks(-45));
    expect(kicks(-45)).toBeLessThan(loud);
    // Talking in a quiet room: syllables come and go, a little over the hum. The lights stir, no more.
    const meter = new SoundMeter();
    const talk = listen(meter, 10, (t) => -62 + 8 * Math.max(0, Math.sin(t * 9) * Math.sin(t * 1.3)));
    expect(Math.max(...talk.slice(30).map((s) => s.level))).toBeLessThan(0.2);
    expect(talk.some((s) => s.beat)).toBe(false);
    // More sensitive: the soft song moves the lights more, and fully at the top.
    expect(kicks(-58, { auto: false, sensitivity: 70 })).toBeGreaterThan(kicks(-58) + 0.15);
    expect(kicks(-58, { auto: false, sensitivity: 100 })).toBeGreaterThan(0.8);
    expect(kicks(-45, { auto: false, sensitivity: 0 })).toBeLessThan(kicks(-45));
    // Auto-adjust: the volume does not count, so the soft song fills the scale too.
    expect(kicks(-58, { auto: true, sensitivity: 0 })).toBeGreaterThan(0.8);
  });

  it('keeps tuning in range', () => {
    expect(cleanSoundTuning(null)).toEqual(DEFAULT_SOUND_TUNING);
    expect(cleanSoundTuning({ auto: true, sensitivity: 250 })).toEqual({ auto: true, sensitivity: 100 });
    expect(cleanSoundTuning({ auto: 'yes', sensitivity: 12.6 })).toEqual({ auto: false, sensitivity: 13 });
  });

  it('reads the pitch in the voice’s range', () => {
    // An analyser's bins (48 kHz, 2048 points): a quiet floor and a note with two harmonics.
    const rate = 48000;
    const size = 2048;
    const sung = (hz: number) => {
      const bins = new Float32Array(size / 2).fill(-110);
      for (const [f, db] of [[hz, -30], [hz * 2, -40], [hz * 3, -48]] as const) bins[Math.round(f / (rate / size))] = db;
      return voicePitch(bins, rate, size)!;
    };
    expect(sung(100)).toBeLessThan(0.15);
    expect(sung(250)).toBeGreaterThan(sung(100) + 0.2);
    expect(sung(800)).toBeGreaterThan(0.8);
    expect(voicePitch(new Float32Array(size / 2).fill(-140), rate, size)).toBeNull();
    // The meter sends it, and keeps the last one through a pause.
    const meter = new SoundMeter();
    const a = meter.step(-30, -36, -50, Array(SOUND_BANDS).fill(-40), 0, 0.7);
    expect(a.pitch).toBeCloseTo(0.7);
    expect(meter.step(-30, -36, -50, Array(SOUND_BANDS).fill(-40), 0.03, null).pitch).toBeCloseTo(0.7);
    expect(cleanSound({ ...a, pitch: 2 })?.pitch).toBe(1);
    expect('pitch' in cleanSound({ ...a, pitch: undefined })!).toBe(false);
  });

  it('follows a song that gets softer', () => {
    const meter = new SoundMeter();
    const kick = (t: number) => (t % 0.5 < 0.1 ? 10 : 0);
    listen(meter, 10, (t) => -20 + kick(t));
    const soft = listen(meter, 15, (t) => -42 + kick(t), 10).slice(-60);
    expect(Math.min(...soft.filter((s) => s.t % 0.5 < 0.1).map((s) => s.level))).toBeGreaterThan(0.8);
    // A steady hum is not music: it reads low however long it lasts.
    const g = new Gauge();
    let v = 0;
    for (let k = 0; k < 600; k++) v = g.read(-35, 1 / 30);
    expect(v).toBeLessThan(0.3);
  });
});
