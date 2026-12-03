import { beforeEach, describe, expect, it, vi } from 'vitest';
import { YARD } from '../../shared/effects.ts';
import { buildStage, sampleLayout, type Layout } from '../../shared/layout.ts';
import { neighbours, SequencePlayer, type Sequence } from '../../shared/sequence.ts';
import { serenade, SERENADE_CHAPTERS, SERENADE_SECONDS } from '../../shared/serenade.ts';
import { crossFrames, LedPlaces } from '../../shared/transitions.ts';
import { sequenceInput } from '../src/sequenceStore.ts';

// The serenade names its clips with random ids, and each clip's effect takes its randomness from
// its id: counted ids make every run play the same, so a test can't pass or fail by luck.
let ids = 0;
vi.mock('../../shared/sequence.ts', async (load) => ({ ...(await load<typeof import('../../shared/sequence.ts')>()), newId: (prefix: string) => `${prefix}-${++ids}` }));
beforeEach(() => {
  ids = 0;
});

/** A yard with depth: the roof and a window on the house, bushes against it, trees and a sunrise out toward the street. */
function yard(): Layout {
  const l = sampleLayout();
  l.fixtures[0] = { ...l.fixtures[0], pixels: 600, points: [200, 420, 560, 700, 800, 900, 1040, 1180, 1400].map((x, i) => ({ x, y: i % 2 ? 330 : 470 })) };
  const base = { deviceId: null, startPixel: 0, reversed: false };
  l.fixtures.push(
    { ...base, id: 'tree-l', name: 'Left tree', kind: 'tree', points: [{ x: 110, y: 820, z: 300 }], radius: 60, height: 300, pattern: 'spiral', turns: 8, pixels: 200 },
    { ...base, id: 'tree-r', name: 'Right tree', kind: 'tree', points: [{ x: 1490, y: 820, z: 300 }], radius: 60, height: 300, pattern: 'spiral', turns: 8, pixels: 200 },
    { ...base, id: 'sun', name: 'Sunrise', kind: 'semicircle', points: [{ x: 1000, y: 820, z: 450 }], radius: 110, strands: 8, pixels: 150 },
    { ...base, id: 'win', name: 'Window', kind: 'line', points: [{ x: 300, y: 560 }, { x: 460, y: 560 }, { x: 460, y: 680 }, { x: 300, y: 680 }], pixels: 100 }
  );
  return l;
}

/** Plays a sequence through, calling `each` with every frame. */
function play(layout: Layout, seq: Sequence, each: (t: number, out: Float32Array) => void, dt = 1 / 30) {
  const stage = buildStage(layout);
  const p = new SequencePlayer(stage, layout, seq);
  const out = new Float32Array(stage.pixelCount * 3);
  while (p.time < seq.duration - dt) {
    p.update(dt, out);
    each(p.time, out);
  }
  return stage;
}

/** Plays part of a sequence, from `from` to `to`. */
function playPart(layout: Layout, seq: Sequence, from: number, to: number, each: (t: number, out: Float32Array) => void, dt = 1 / 30) {
  const stage = buildStage(layout);
  const p = new SequencePlayer(stage, layout, seq);
  const out = new Float32Array(stage.pixelCount * 3);
  p.seek(from);
  while (p.time < to) {
    p.update(dt, out, false);
    each(p.time, out);
  }
  return stage;
}

const lum = (out: Float32Array, i: number) => Math.min(1, Math.max(out[i * 3], out[i * 3 + 1], out[i * 3 + 2]));

describe('the serenade', () => {
  it('is a valid sequence for any yard, in chapters, and clips on a layer only meet to cross over', () => {
    const many: Layout = { ...sampleLayout(), fixtures: Array.from({ length: 70 }, (_, i) => ({ id: `b${i}`, name: `Bush ${i}`, kind: 'bush' as const, points: [{ x: 20 + i * 22, y: 760, z: 40 }], radius: 10, pattern: 'fill' as const, pixels: 20, deviceId: null, startPixel: 0, reversed: false })) };
    for (const layout of [yard(), sampleLayout(), { ...sampleLayout(), fixtures: [] }, many]) {
      const seq = serenade(layout);
      const parsed = sequenceInput.safeParse(seq);
      expect(parsed.success, JSON.stringify(parsed.error?.issues[0])).toBe(true);
      expect(seq.duration).toBe(SERENADE_SECONDS);
      expect(seq.markers.map((m) => m.label)).toEqual(SERENADE_CHAPTERS.map((c) => c.label));
      for (const t of seq.tracks) {
        const list = neighbours(t);
        list.forEach(({ clip, prev }, i) => {
          // A clip that comes in over the one before it says how; it never reaches the one after that.
          if (prev) expect(clip.transitionIn, `${t.name} at ${clip.start}`).toBeTruthy();
          const after = list[i + 2]?.clip;
          if (after) expect(after.start, `${t.name} at ${clip.start}`).toBeGreaterThanOrEqual(clip.start + clip.duration - 1e-6);
          expect(clip.start + clip.duration).toBeLessThanOrEqual(SERENADE_SECONDS + 1e-6);
        });
      }
    }
  });

  it('never flashes or strobes, and starts and ends in the dark so it loops', () => {
    const seq = serenade(yard());
    for (const c of seq.tracks.flatMap((t) => t.clips)) {
      expect(['strobe', 'blink', 'hyperspace', 'supernova', 'starburst', 'storm']).not.toContain(c.effect.effect);
      expect(['flash', 'random']).not.toContain(c.transitionIn);
      expect(['flash', 'random']).not.toContain(c.transitionOut);
    }
    let prev: Float32Array | null = null;
    let worst = 0;
    let first = -1;
    let last = 0;
    play(yard(), seq, (t, out) => {
      const n = out.length / 3;
      let sum = 0;
      let change = 0;
      for (let i = 0; i < n; i++) {
        sum += lum(out, i);
        if (prev) change += lum(out, i) - lum(prev, i);
      }
      // The yard as a whole brightens and dims slowly: never by much from one frame to the next.
      worst = Math.max(worst, Math.abs(change / n));
      if (first < 0) first = sum / n;
      last = sum / n;
      prev = out.slice();
    });
    expect(worst).toBeLessThan(0.05);
    expect(first).toBeLessThan(0.01);
    expect(last).toBeLessThan(0.01);
  });

  it('gives every object a layer of its own, with looks that light only it', () => {
    const layout = yard();
    const seq = serenade(layout);
    for (const f of layout.fixtures) {
      const lane = seq.tracks.find((t) => t.name === f.name);
      expect(lane, f.name).toBeTruthy();
      expect(lane!.clips.length).toBeGreaterThanOrEqual(5);
      expect(lane!.clips.every((c) => c.targets.length === 1 && c.targets[0] === f.id), f.name).toBe(true);
    }
    // In the Jewels, the objects take different colors at once.
    const at = SERENADE_CHAPTERS.find((c) => c.label === 'Jewels')!.t + 8;
    const colors = new Set(seq.tracks.flatMap((t) => t.clips.filter((c) => c.start <= at && c.start + c.duration > at && c.targets[0] !== YARD).map((c) => c.effect.colors?.[0])));
    expect(colors.size).toBeGreaterThanOrEqual(6);
  });

  it('moves light every way through the yard: side to side, up and down, to the street and back', () => {
    const seq = serenade(yard());
    const ways = new Set(seq.tracks.flatMap((t) => t.clips.flatMap((c) => [c.transitionIn, c.transitionOut, c.effect.direction])));
    for (const w of ['wipeRight', 'wipeLeft', 'wipeUp', 'wipeDown', 'wipeToward', 'wipeAway', 'right', 'up', 'down', 'toward', 'away', 'out']) expect(ways, w).toContain(w);
    // The drifting light: one part of the yard at a time, never the whole yard, and never dark.
    const sky = seq.tracks.find((t) => t.name === 'Yard 3-D')!;
    const drift = sky.clips.filter((c) => c.start >= 38 && c.start < 64);
    expect(drift.length).toBeGreaterThanOrEqual(9);
    expect(drift.every((c) => !c.targets.includes(YARD))).toBe(true);
    const layout = yard();
    // Once the first part is lit, a good part of the yard always glows while the light moves.
    let least = 1;
    play(layout, seq, (t, out) => {
      if (t < 41 || t > 64) return;
      let lit = 0;
      for (let i = 0; i < out.length / 3; i++) if (lum(out, i) > 0.08) lit++;
      least = Math.min(least, lit / (out.length / 3));
    });
    expect(least).toBeGreaterThan(0.25);
  });

  it('casts a spell of stardust only now and then: brief wisps of white glitter from the bushes to the roof', () => {
    const layout = yard();
    const seq = serenade(layout);
    const dust = seq.tracks.find((t) => t.name === 'Stardust on the wind')!;
    expect(dust.clips.map((c) => c.effect.effect)).toEqual(['stardust', 'stardust', 'stardust']);
    const starts = dust.clips.map((c) => c.start);
    for (const c of dust.clips) expect(c.duration).toBeLessThanOrEqual(10);
    // Rare: far apart, never twice in a minute.
    for (let k = 1; k < starts.length; k++) expect(starts[k] - starts[k - 1]).toBeGreaterThan(45);
    // The first wisps glint white (every color high at once) on the roof and on objects on the ground.
    const glinted = new Set<string>();
    const stage = buildStage(layout);
    const c = dust.clips[0];
    playPart(layout, seq, c.start, c.start + c.duration, (_t, out) => {
      for (const f of stage.fixtures) {
        for (let i = f.offset; i < f.offset + f.count; i++) if (Math.min(out[i * 3], out[i * 3 + 1], out[i * 3 + 2]) > 0.7) glinted.add(f.id);
      }
    });
    expect(glinted.has('roof'), [...glinted].join()).toBe(true);
    expect(glinted.size).toBeGreaterThanOrEqual(3);
  });

  it('turns the mood with canvases of color, and now and then moves briskly', () => {
    const layout = yard();
    const seq = serenade(layout);
    const T = SERENADE_CHAPTERS.find((c) => c.label === 'Canvases')!.t;
    // The yard's color, on average, at four moments: each canvas has a tone of its own.
    const tones: number[][] = [];
    const at = [T + 2.5, T + 8, T + 13, T + 20];
    playPart(layout, seq, T - 1, T + 21, (t, out) => {
      if (tones.length >= at.length || t < at[tones.length]) return;
      const sum = [0, 0, 0];
      for (let i = 0; i < out.length; i++) sum[i % 3] += out[i];
      const total = sum[0] + sum[1] + sum[2];
      tones.push(sum.map((v) => v / total));
    });
    expect(tones.length).toBe(4);
    for (let k = 1; k < tones.length; k++) expect(Math.hypot(...tones[k].map((v, j) => v - tones[k - 1][j])), `canvas ${k}`).toBeGreaterThan(0.05);
    // Brisk moments: a breeze of light that crosses the yard in two seconds, a color that runs back along the roof.
    const bands = seq.tracks.find((t) => t.name === 'Bands of light through the yard')!;
    expect(bands.clips.some((c) => c.duration <= 2.5)).toBe(true);
    const walk = seq.tracks.find((t) => t.name === 'A color walks along the house')!.clips;
    const gaps = (name: string) => walk.filter((c) => c.name === name).map((c, i, l) => (l[i + 1] ? l[i + 1].start - c.start : Infinity));
    expect(Math.min(...gaps('Runs back'))).toBeLessThan(Math.min(...gaps('Walks right')) * 0.6);
  });
});

describe('the wipes to the front and to the back', () => {
  it('go by how far each LED stands from the house', () => {
    const layout = yard();
    const stage = buildStage(layout);
    const places = new LedPlaces(stage);
    const n = stage.pixelCount;
    const from = new Float32Array(n * 3).fill(0);
    const to = new Float32Array(n * 3).fill(1);
    const out = new Float32Array(n * 3);
    const roof = stage.fixtures.find((f) => f.id === 'roof')!;
    const sun = stage.fixtures.find((f) => f.id === 'sun')!;
    const level = (f: typeof roof) => {
      let s = 0;
      for (let i = f.offset; i < f.offset + f.count; i++) s += out[i * 3];
      return s / f.count;
    };
    // Halfway toward the street, the house has changed and the sunrise out front has not.
    crossFrames('wipeToward', 0.4, from, to, out, places);
    expect(level(roof)).toBeGreaterThan(0.9);
    expect(level(sun)).toBeLessThan(0.1);
    crossFrames('wipeAway', 0.4, from, to, out, places);
    expect(level(roof)).toBeLessThan(0.1);
    expect(level(sun)).toBeGreaterThan(0.9);
  });

  it('on a yard with no depth, go from the top down to the front', () => {
    const layout: Layout = { ...sampleLayout(), fixtures: sampleLayout().fixtures.map((f) => ({ ...f, points: f.points.map((p) => ({ x: p.x, y: p.y })) })) };
    const stage = buildStage(layout);
    const places = new LedPlaces(stage);
    const n = stage.pixelCount;
    const out = new Float32Array(n * 3);
    crossFrames('wipeToward', 0.5, new Float32Array(n * 3), new Float32Array(n * 3).fill(1), out, places);
    const roof = stage.fixtures[0];
    const bush = stage.fixtures[1];
    expect(out[(roof.offset + Math.floor(roof.count / 2)) * 3]).toBeGreaterThan(0.9);
    expect(out[bush.offset * 3]).toBeLessThan(0.1);
  });
});
