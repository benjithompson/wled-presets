import { afterEach, describe, expect, it, vi } from 'vitest';
import http from 'node:http';
import { WebSocket } from 'ws';
import { sampleLayout } from '../../shared/layout.ts';
import { cleanSound, volumeColor, type SoundSample } from '../../shared/sound.ts';
import { GameHost } from '../src/game/host.ts';
import { soundGame } from '../src/game/sound.ts';
import { Yard } from '../src/game/kit.ts';
import { Gauge, SoundMeter } from '../../web/src/lib/soundMeter.ts';
import { seedRandom, setup } from './harness.ts';

afterEach(() => vi.restoreAllMocks());

/** The game, and the LEDs nearest the middle of the lights and farthest from it. */
function visualizer() {
  const s = setup(soundGame);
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
    v.game.sound({ level: 0, bass: 0, treble: 0, beat: false, ...sample });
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
    hear(v, { level: 0 }, 2);
    hear(v, { level: 1, bass: 1, beat: true }, 0.1);
    hear(v, { level: 1 }, 0.1);
    const now = v.frame.data.slice();
    expect(mean(now, v.middle)).toBeGreaterThan(0.5);
    expect(share(now, v.edge)).toBeLessThan(0.05);
    // The sound stops: a moment later the middle has gone quiet, and the wave reaches the edges.
    hear(v, { level: 0 }, 1.2);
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

  it('colors the wave by the volume: blue when quiet, warm when loud', () => {
    seedRandom(3);
    const quiet = visualizer();
    hear(quiet, { level: 0.3 }, 1.5);
    const loud = visualizer();
    hear(loud, { level: 1 }, 1.5);
    const tint = (v: ReturnType<typeof visualizer>) => {
      const [r, , b] = [0, 1, 2].map((c) => v.middle.reduce((s, i) => s + v.frame.data[i * 3 + c], 0));
      return r / b;
    };
    expect(tint(quiet)).toBeLessThan(0.5);
    expect(tint(loud)).toBeGreaterThan(1.5);
    expect(volumeColor(0)[2]).toBeGreaterThan(volumeColor(0)[0]);
    expect(volumeColor(1)[0]).toBeGreaterThan(volumeColor(1)[2]);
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
    const good = { level: 0.5, bass: 0.2, treble: 1, beat: true };
    expect(cleanSound(good)).toEqual(good);
    expect(cleanSound({ ...good, level: 7 })).toMatchObject({ level: 1 });
    expect(cleanSound({ ...good, beat: 'yes' })).toMatchObject({ beat: false });
    expect(cleanSound({ ...good, level: 'loud' })).toBeNull();
    expect(cleanSound({ ...good, bass: Number.NaN })).toBeNull();
    expect(cleanSound({ level: 0.5 })).toBeNull();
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
    expect(status).toMatchObject({ game: 'sound', sound: { visual: 'ripple', hearing: false } });
    ws.send(JSON.stringify({ type: 'sound', level: 'loud', bass: 0, treble: 0, beat: false }));
    await new Promise((r) => setTimeout(r, 80));
    expect(status).toMatchObject({ sound: { hearing: false } });
    ws.send(JSON.stringify({ type: 'sound', level: 0.8, bass: 0.5, treble: 0.3, beat: true }));
    await new Promise((r) => setTimeout(r, 150));
    expect(status).toMatchObject({ sound: { hearing: true } });
    ws.close();
    host.stop();
    server.close();
  });
});

describe('The phone’s sound meter', () => {
  /** Readings 30 times a second for `seconds`, from `db(t)` (loudness; the bass a little under it). */
  function listen(meter: SoundMeter, seconds: number, db: (t: number) => number, from = 0) {
    const out: (SoundSample & { t: number })[] = [];
    for (let k = 0; k < Math.round(seconds * 30); k++) {
      const t = from + k / 30;
      out.push({ ...meter.step(db(t), db(t) - 6, db(t) - 20, t), t });
    }
    return out;
  }

  it('reads a quiet room as nothing', () => {
    const meter = new SoundMeter();
    const room = listen(meter, 10, (t) => -70 + 2 * Math.sin(t * 7));
    expect(Math.max(...room.slice(30).map((s) => s.level))).toBe(0);
    expect(room.some((s) => s.beat)).toBe(false);
  });

  it('fills the scale with music, soft or loud, and finds its beats', () => {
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
