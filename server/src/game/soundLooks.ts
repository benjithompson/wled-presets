import type { Stage } from '../../../shared/layout.ts';
import { clamp01, hsv, mix, seededRandom, smooth, WHITE, type Rgb } from '../../../shared/color.ts';
import { Noise } from '../../../shared/effects.ts';
import { bandColor, SOUND_BANDS } from '../../../shared/sound.ts';
import type { Part, Yard } from './kit.ts';

// The looks of Sound Waves (see sound.ts): each one turns what the phone hears (the Ear) into
// light on the yard, every frame. They are as unlike each other as can be:
//   Ripple     the sound rolls out from the middle as a wave and breaks into glitter at the edges:
//              its color the pitch, its brightness the volume, white when it is loud.
//   Spectrum   an equalizer: every object is a bar of its own band, and the roof a mirrored
//              analyzer with the bass in the middle.
//   Fountains  every object is a fountain: light leaps up out of it to the music, and on each
//              beat a burst flies up to the roof and splashes along it.
//   Lasers     a laser show: beams fan, cross, spin and scan through the yard, in a new color on
//              every beat and a new figure every few bars.
//   Aurora     northern lights: curtains of light hang over the yard and dance, taller and
//              faster with the music, and every beat surges across them.

/** What the phone hears, smoothed for drawing (see Ear in sound.ts). Levels are 0..1. */
export interface Ear {
  clock: number;
  /** How loud, following the music quickly. */
  level: number;
  /** How loud the music has been over the last second or so. */
  average: number;
  /** The level above the music around it: a hit stands out (0..1.2). */
  swell: number;
  bass: number;
  treble: number;
  /** The spectrum, low to high (SOUND_BANDS). */
  bands: Float32Array;
  /** A beat's punch: 1 as it lands (more with more bass), fading in a fraction of a second. */
  kick: number;
  /** A beat landed in this frame. */
  beat: boolean;
  /** Beats so far. */
  beats: number;
}

/** Where light goes. */
export type Put = (i: number, color: Rgb, amount: number) => void;

/** A look: draws one frame of the yard. */
export interface Look {
  draw(dt: number, ear: Ear, put: Put): void;
}

/** The yard as the looks see it: its parts, and where its lights are. */
export interface Room {
  stage: Stage;
  yard: Yard;
  /** The LEDs in use. */
  lit: Int32Array;
  minX: number;
  maxX: number;
  minY: number;
  maxY: number;
  cx: number;
  cy: number;
  /** The objects other than the roof, left to right. */
  parts: Part[];
}

export function room(stage: Stage, yard: Yard): Room {
  const pos = stage.positions;
  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  for (const i of yard.lit) {
    minX = Math.min(minX, pos[i * 2]);
    maxX = Math.max(maxX, pos[i * 2]);
    minY = Math.min(minY, pos[i * 2 + 1]);
    maxY = Math.max(maxY, pos[i * 2 + 1]);
  }
  if (!yard.lit.length) minX = maxX = minY = maxY = 0;
  const parts = [...yard.bushes, ...yard.trees, ...yard.decor].filter((p) => p.fixture.kind !== 'roof').sort((a, b) => a.x - b.x);
  return { stage, yard, lit: yard.lit, minX, maxX, minY, maxY, cx: (minX + maxX) / 2, cy: (minY + maxY) / 2, parts };
}

const SHADES = 64;

// ---------- Ripple ----------

/** Ripple's colors by pitch, 0 (the bass) to 1 (the treble): the bands' colors, fully saturated, red through blue. */
const PITCH: Rgb[] = Array.from({ length: SHADES + 1 }, (_, k) => hsv((0.98 + (k / SHADES) * 0.7) % 1));
const pitchColor = (p: number) => PITCH[Math.round(clamp01(p) * SHADES)];

/** Where the sound is in the spectrum now, 0 (all bass) to 1 (all treble); `last` when there is none. */
function pitchOf(bands: Float32Array, last: number): number {
  let sum = 0;
  let at = 0;
  for (let k = 0; k < bands.length; k++) {
    // Squared: the loudest bands count most, so the color moves with the music.
    const w = bands[k] * bands[k];
    sum += w;
    at += w * k;
  }
  return sum > 0.01 ? at / sum / Math.max(1, bands.length - 1) : last;
}

/** Ripple: up to this level the color is fully saturated; from there to the top it runs to white. */
const WHITE_FROM = 0.78;

/**
 * The sound pours out of the middle of the yard as a wave that rolls outward, so every LED shows
 * what was heard a moment ago, longer ago the farther out it is. Its color is the pitch (where
 * the sound is in the spectrum: red for the bass through to blue for the treble), its brightness
 * the volume: music at a normal volume is in full color, and the loudest moments, near clipping,
 * run to white. Each beat sends a white-edged shockwave after it. On its way out the wave spends
 * itself: past the middle it thins and breaks up into glitter.
 */
export function ripple(r: Room): Look {
  const pos = r.stage.positions;
  const lit = r.lit;
  /** Seconds for the wave to roll from the middle to the farthest LED. */
  const TRAVEL = 1.5;
  /** The wave's memory: one sample this often. */
  const STEP = 1 / 120;
  /** Glitter: sparks a second per LED at a full wave, and how fast a spark fades. */
  const SPARK_RATE = 9;
  const SPARK_FADE = 7;

  // Each LED's distance from the middle: 0 for the nearest LED (the middle itself may have
  // none, between the roof and the bushes), 1 for the farthest.
  const away = new Float32Array(lit.length);
  let near = Infinity;
  let far = 0;
  lit.forEach((i, k) => {
    away[k] = Math.hypot(pos[i * 2] - r.cx, pos[i * 2 + 1] - r.cy);
    near = Math.min(near, away[k]);
    far = Math.max(far, away[k]);
  });
  for (let k = 0; k < away.length; k++) away[k] = (away[k] - near) / Math.max(1e-6, far - near);

  // The wave's memory, newest at `head`: the pitch (its color), the level (its brightness, and
  // white when loud) and the beats' shockwaves, as they left the middle.
  const size = Math.ceil(TRAVEL / STEP) + 4;
  const pitchAt = new Float32Array(size);
  const levelAt = new Float32Array(size);
  const kickAt = new Float32Array(size);
  let head = 0;
  let due = 0;
  /** The pitch, followed over a moment so the color glides instead of flickering. */
  let pitch = 0.3;
  // Glitter, per LED: how bright its spark is now, the pitch and level it carries and how white it is.
  const spark = new Float32Array(lit.length);
  const sparkPitch = new Float32Array(lit.length);
  const sparkLevel = new Float32Array(lit.length);
  const sparkWhite = new Float32Array(lit.length);

  /** The wave's color at a pitch and level: full color, running to white near the top. */
  const colorOf = (p: number, v: number) => mix(pitchColor(p), WHITE, 0.9 * smooth(WHITE_FROM, 1, v));
  /** Its brightness: up with the volume, with a push when a hit stands out of the music around it. */
  const brightOf = (v: number, average: number) => Math.min(1.25, 0.12 + 0.85 * v + 0.9 * Math.max(0, v - average));

  /** The memory `delay` seconds back, between samples. */
  function back(a: Float32Array, delay: number) {
    const t = delay / STEP;
    const k = Math.floor(t);
    const f = t - k;
    const i0 = (head - k + size * 2) % size;
    const i1 = (i0 - 1 + size) % size;
    return a[i0] + (a[i1] - a[i0]) * f;
  }

  return {
    draw(dt, ear, put) {
      pitch += (pitchOf(ear.bands, pitch) - pitch) * (1 - Math.exp(-dt / 0.08));
      for (due += dt; due >= STEP; due -= STEP) {
        head = (head + 1) % size;
        pitchAt[head] = pitch;
        levelAt[head] = ear.level;
        kickAt[head] = ear.kick;
      }
      const sparkKeep = Math.exp(-dt * SPARK_FADE);
      const sparkle = 0.55 + 0.9 * ear.treble;
      for (let k = 0; k < lit.length; k++) {
        const i = lit[k];
        const u = away[k];
        const delay = u * TRAVEL;
        const p = back(pitchAt, delay);
        const v = back(levelAt, delay);
        const s = brightOf(v, ear.average);
        const hit = back(kickAt, delay);
        // The wave is whole in the middle and thins on its way out, where glitter takes over.
        const whole = 1 - smooth(0.22, 0.82, u);
        const spent = 1 - 0.4 * u;
        const c = colorOf(p, v);
        put(i, c, s * whole * spent);
        if (hit > 0.02) put(i, mix(c, WHITE, 0.55), hit * 0.85 * whole * spent);
        // Glitter: new sparks where the wave passes, the more the stronger it is there.
        const rate = (s * 0.45 + hit * 2.4) * smooth(0.12, 0.6, u) * (1 - 0.3 * u) * sparkle * SPARK_RATE;
        if (Math.random() < rate * dt) {
          const b = 0.6 + 0.4 * Math.random();
          if (b > spark[k]) {
            spark[k] = b;
            sparkPitch[k] = p;
            sparkLevel[k] = v;
            sparkWhite[k] = 0.15 + 0.35 * Math.random() + 0.3 * hit;
          }
        }
        if (spark[k] > 0.01) {
          // Squared: a quick bright flash with a short tail, a glint rather than a glow.
          put(i, mix(colorOf(sparkPitch[k], sparkLevel[k]), WHITE, Math.min(0.85, sparkWhite[k])), spark[k] * spark[k] * 1.1);
          spark[k] *= sparkKeep;
        } else spark[k] = 0;
      }
    }
  };
}

// ---------- Spectrum ----------

/**
 * An equalizer for the whole yard. Every object is a bar: it fills from the ground up with its
 * band, brighter toward the top, with a white cap that the bar pushes up and that falls back
 * slowly, as on a hi-fi. The bands go out from the middle of the yard: the bass in the middle,
 * the treble at the far ends, so the yard plays as a mirror. The roof is an analyzer of its own,
 * mirrored about the middle of the house: a block per band on each side, lighting out from the
 * block's middle as its band rises.
 */
export function spectrum(r: Room): Look {
  const B = SOUND_BANDS;
  const pos = r.stage.positions;
  // Objects by distance from the middle: the nearest plays the bass, the farthest the treble.
  const order = [...r.parts].sort((a, b) => Math.abs(a.x - r.cx) - Math.abs(b.x - r.cx));
  const bandOf = new Map(order.map((p, k) => [p, order.length < 2 ? 0 : Math.round((k / (order.length - 1)) * (B - 1))]));
  const colors = Array.from({ length: B }, (_, k) => bandColor(k));
  const caps = colors.map((c) => mix(c, WHITE, 0.65));
  // Each band's bar, and its cap: where it is, how long it holds, how fast it falls.
  const bar = new Float32Array(B);
  const cap = new Float32Array(B);
  const hold = new Float32Array(B);
  const fall = new Float32Array(B);

  // The roof, mirrored: each LED's side of the middle, its band, and where it is in its block
  // (0 in the block's middle, 1 at its ends).
  const roofLeds = Array.from(r.yard.roof.track.leds);
  const half = Math.max(1e-6, (r.maxX - r.minX) / 2);
  const roofBand = new Int8Array(roofLeds.length);
  const roofIn = new Float32Array(roofLeds.length);
  roofLeds.forEach((i, k) => {
    const t = Math.min(0.9999, Math.abs(pos[i * 2] - r.cx) / half) * B;
    roofBand[k] = Math.floor(t);
    roofIn[k] = Math.abs(t - Math.floor(t) - 0.5) * 2;
  });

  return {
    draw(dt, ear, put) {
      for (let k = 0; k < B; k++) {
        // The bars rise at once and sink back; louder music fills them nearly to the top.
        const want = clamp01(ear.bands[k] * 1.08 + (k < 2 ? 0.15 * ear.kick : 0));
        bar[k] = want > bar[k] ? want : Math.max(want, bar[k] - 1.6 * dt);
        if (bar[k] >= cap[k]) {
          cap[k] = bar[k];
          hold[k] = 0.35;
          fall[k] = 0;
        } else if ((hold[k] -= dt) < 0) {
          fall[k] += 2.2 * dt;
          cap[k] = Math.max(bar[k], cap[k] - fall[k] * dt);
        }
      }
      for (const p of r.parts) {
        const k = bandOf.get(p)!;
        const h = bar[k];
        const c = colors[k];
        for (let j = 0; j < p.count; j++) {
          const u = p.up[j];
          const i = p.offset + j;
          if (u <= h) put(i, h > 0 ? mix(c, WHITE, 0.25 * (u / h) ** 4) : c, 0.3 + 0.7 * (h > 0 ? u / h : 0) ** 1.5);
          else put(i, c, 0.05);
          const d = (u - cap[k]) / 0.045;
          if (cap[k] > 0.02 && d > -2.5 && d < 2.5) put(i, caps[k], Math.exp(-d * d) * 0.95);
        }
      }
      for (let n = 0; n < roofLeds.length; n++) {
        const k = roofBand[n];
        const at = roofIn[n];
        const i = roofLeds[n];
        // A dark gap between blocks keeps them apart.
        if (at > 0.88) continue;
        const h = bar[k] * 0.88;
        if (at <= h) put(i, colors[k], 0.35 + 0.65 * (h > 0 ? at / h : 0));
        else put(i, colors[k], 0.04);
        const d = (at - cap[k] * 0.88) / 0.05;
        if (cap[k] > 0.02 && d > -2 && d < 2) put(i, caps[k], Math.exp(-d * d) * 0.9);
      }
    }
  };
}

// ---------- Fountains ----------

interface Drop {
  x: number;
  y: number;
  vx: number;
  vy: number;
  age: number;
  life: number;
  color: Rgb;
  size: number;
  /** A beat's burst: it splashes along the roof when it reaches it. */
  big: boolean;
  splashed: boolean;
}

interface Runner {
  pos: number;
  v: number;
  age: number;
  color: Rgb;
}

/**
 * Every object is a fountain. Light pools in its foot with the music, and drops leap up out of
 * it, higher and more of them the louder it is, and fall back through it. On every beat each
 * fountain shoots a burst far up; the drops that reach the roof splash along it, two sparks
 * running off each way. The fountains take turns leading: each beat, the colors move one
 * fountain along, so the color dance goes round the yard.
 */
export function fountains(r: Room): Look {
  const { stage, yard } = r;
  const H = Math.max(stage.scale * 2, r.maxY - r.minY);
  const G = H * 2.8;
  const roof = yard.roof;
  // The nozzles: the foot of every object (with none, a few along the ground under the roof).
  const nozzles = r.parts.length
    ? r.parts.map((p) => ({ x: p.x, y: p.bottom, w: (p.right - p.left) / 2, part: p as Part | null }))
    : [0.2, 0.5, 0.8].map((t) => ({ x: r.minX + (r.maxX - r.minX) * t, y: r.maxY + H * 0.1, w: H * 0.1, part: null as Part | null }));
  const drops: Drop[] = [];
  const runners: Runner[] = [];
  const due = new Float32Array(nozzles.length);
  const radius = Math.max(stage.scale * 0.3, H * 0.045);
  let turn = 0;
  // The roof over each x (in columns across the yard), to see when a drop reaches it, and where.
  const COLS = 256;
  const colOf = (x: number) => Math.max(0, Math.min(COLS, Math.round(((x - r.minX) / Math.max(1, r.maxX - r.minX)) * COLS)));
  const roofPos = Int32Array.from({ length: COLS + 1 }, (_, c) => (roof.n ? roof.above(r.minX + ((r.maxX - r.minX) * c) / COLS) : 0));
  const roofAt = Float32Array.from(roofPos, (p) => (roof.n ? roof.point(p).y : -Infinity));
  const roofY = (x: number) => roofAt[colOf(x)];
  const roofAbove = nozzles.map((z) => ({ y: roofY(z.x) }));
  const hue = (k: number) => hsv(((k + turn) / Math.max(3, nozzles.length)) * 0.85 + 0.05 * Math.sin(k));

  function launch(k: number, height: number, big: boolean) {
    const z = nozzles[k];
    const vy = -Math.sqrt(2 * G * Math.max(height, H * 0.05));
    drops.push({
      x: z.x + (Math.random() - 0.5) * z.w * 0.8,
      y: z.y,
      vx: (Math.random() - 0.5) * H * (big ? 0.5 : 0.3),
      vy: vy * (0.85 + 0.3 * Math.random()),
      age: 0,
      life: 2.5,
      color: big ? mix(hue(k), WHITE, 0.25) : hue(k),
      size: big ? 1.25 : 0.8 + 0.4 * Math.random(),
      big,
      splashed: false
    });
  }

  return {
    draw(dt, ear, put) {
      if (ear.beat) {
        turn++;
        // Every fountain bursts: higher with more bass, reaching over the roof on a strong beat.
        for (let k = 0; k < nozzles.length; k++) {
          const top = roofAbove[k].y;
          const reach = Number.isFinite(top) ? nozzles[k].y - top : H;
          const height = reach * (0.75 + 0.55 * ear.bass);
          for (let n = 0; n < 7 + Math.round(ear.bass * 6); n++) if (drops.length < 600) launch(k, height * (0.8 + 0.25 * Math.random()), true);
        }
      }
      // Between beats, each fountain plays its own band: low on the left, high on the right.
      for (let k = 0; k < nozzles.length; k++) {
        const band = ear.bands[Math.min(SOUND_BANDS - 1, Math.round((k / Math.max(1, nozzles.length - 1)) * (SOUND_BANDS - 1)))];
        const v = 0.35 * ear.level + 0.65 * band;
        due[k] += dt * 30 * v ** 1.5;
        for (; due[k] >= 1; due[k]--) if (drops.length < 600) launch(k, H * (0.12 + 0.4 * v), false);
      }
      const flicker = 0.5 * ear.treble;
      for (let n = drops.length - 1; n >= 0; n--) {
        const d = drops[n];
        const wasBelow = d.y > roofY(d.x);
        d.vy += G * dt;
        d.vx *= Math.exp(-dt * 0.8);
        d.x += d.vx * dt;
        d.y += d.vy * dt;
        d.age += dt;
        if (d.big && !d.splashed && d.vy < 0 && wasBelow && d.y <= roofY(d.x) && roof.n) {
          d.splashed = true;
          if (runners.length < 80) {
            const p = roofPos[colOf(d.x)];
            const speed = roof.n * (0.35 + 0.25 * Math.random());
            runners.push({ pos: p, v: speed, age: 0, color: d.color }, { pos: p, v: -speed, age: 0, color: d.color });
          }
        }
        if (d.age > d.life || d.y > r.maxY + H * 0.3) {
          drops.splice(n, 1);
          continue;
        }
        const fade = 1 - smooth(d.life * 0.5, d.life, d.age);
        const twinkle = 1 - flicker * Math.random();
        yard.within(d.x, d.y, radius * d.size, (i, d2) => put(i, d.color, (1 - d2) * (1 - d2) * fade * twinkle * (d.big ? 1.1 : 0.8)));
      }
      for (let n = runners.length - 1; n >= 0; n--) {
        const s = runners[n];
        s.age += dt;
        s.pos += s.v * dt;
        if (s.age > 0.9 || s.pos < -3 || s.pos > roof.n + 3) {
          runners.splice(n, 1);
          continue;
        }
        const a = (1 - s.age / 0.9) ** 1.5;
        roof.splat(put, s.pos, mix(s.color, WHITE, 0.35), 1.8, a);
        roof.splat(put, s.pos - Math.sign(s.v) * 4, s.color, 4, a * 0.35);
      }
      // The pools: each object's foot glows in its color with its band.
      for (let k = 0; k < nozzles.length; k++) {
        const p = nozzles[k].part;
        if (!p) continue;
        const c = hue(k);
        const glow = 0.12 + 0.55 * ear.level;
        for (let j = 0; j < p.count; j++) {
          const u = p.up[j];
          if (u < 0.3) put(p.offset + j, c, glow * (1 - u / 0.3) ** 1.5);
        }
      }
    }
  };
}

// ---------- Lasers ----------

/** Laser colors: the ones a laser projector really has. */
const LASER: Rgb[] = [
  [0.05, 1, 0.1],
  [0, 0.75, 1],
  [1, 0, 0.6],
  [1, 0.05, 0.02],
  [0.15, 0.1, 1],
  [1, 0.65, 0.05]
];

/** The laser show's figures, one after another every few bars. */
const FIGURES = ['fan', 'cross', 'star', 'scan', 'tunnel'] as const;
type Figure = (typeof FIGURES)[number];

/**
 * A laser show through the whole yard. Beams of light cut straight lines across it, catching
 * every object they pass through, the louder the more of them. They make a figure: a fan from
 * the ground in the middle, two fans crossing from the corners, a star spinning in the middle,
 * level beams scanning up and down, a tunnel of beams turning round the middle. On every beat
 * the beams jump to a new angle and change color; every eight beats the figure changes. A haze
 * of the beams' color hangs in the yard, and a hard beat strobes it.
 */
export function lasers(r: Room): Look {
  const { stage, lit } = r;
  const pos = stage.positions;
  const W = Math.max(1, r.maxX - r.minX);
  const H = Math.max(1, r.maxY - r.minY);
  const BEAMS = 8;
  /** Half the beam's width (layout units): about 15 cm, but at least a little of the yard. */
  const width = Math.max(stage.scale * 0.2, Math.min(W, H) * 0.025);
  let figure: Figure = 'fan';
  let figureAt = 0;
  let color = 0;
  /** The sweep: where it is, where the last beat sent it, and its own slow swing. */
  let angle = 0;
  let target = 0;
  let swing = 0;
  let flash = 0;
  const ox = new Float32Array(BEAMS);
  const oy = new Float32Array(BEAMS);
  const dx = new Float32Array(BEAMS);
  const dy = new Float32Array(BEAMS);
  const on = new Float32Array(BEAMS);
  const ray = new Uint8Array(BEAMS);

  /** Where each beam starts and which way it goes, for the figure now. */
  function aim(t: number) {
    const a = angle + 0.35 * Math.sin(swing);
    for (let k = 0; k < BEAMS; k++) {
      const s = k / (BEAMS - 1) - 0.5;
      let x = r.cx;
      let y = r.maxY + H * 0.08;
      let th = -Math.PI / 2;
      ray[k] = 1;
      switch (figure) {
        case 'fan':
          th = -Math.PI / 2 + s * 2.2 + a * 0.6;
          break;
        case 'cross': {
          const left = k % 2 === 0;
          x = left ? r.minX : r.maxX;
          th = left ? -0.25 - (k / BEAMS) * 1.1 + a * 0.5 : -Math.PI + 0.25 + (k / BEAMS) * 1.1 - a * 0.5;
          break;
        }
        case 'star':
          x = r.cx;
          y = r.cy;
          th = (k / BEAMS) * Math.PI * 2 + t * 0.8 + a;
          break;
        case 'scan':
          // Level beams across the whole yard, at heights that sweep up and down.
          x = r.minX - W;
          y = r.cy + (H / 2) * Math.sin(a * 2 + k * 0.8 + t * 1.3) * (0.4 + 0.6 * Math.abs(s) * 2);
          th = 0;
          ray[k] = 0;
          break;
        case 'tunnel':
          x = r.cx + Math.cos((k / BEAMS) * Math.PI * 2 + t * 1.5) * W * 0.18;
          y = r.cy + Math.sin((k / BEAMS) * Math.PI * 2 + t * 1.5) * H * 0.18;
          th = (k / BEAMS) * Math.PI * 2 + t * 1.5 + a;
          break;
      }
      ox[k] = x;
      oy[k] = y;
      dx[k] = Math.cos(th);
      dy[k] = Math.sin(th);
    }
  }

  return {
    draw(dt, ear, put) {
      const t = ear.clock;
      if (ear.beat) {
        color = (color + 1) % LASER.length;
        target += (Math.random() < 0.5 ? -1 : 1) * (0.35 + 0.5 * Math.random());
        if (Math.abs(target) > 1.2) target *= -0.5;
        flash = Math.max(flash, ear.bass > 0.75 ? 1 : 0);
        if (ear.beats - figureAt >= 8) {
          figureAt = ear.beats;
          figure = FIGURES[(FIGURES.indexOf(figure) + 1) % FIGURES.length];
        }
      }
      // The beams snap to the beat's angle, and swing on their own with the music.
      angle += (target - angle) * (1 - Math.exp(-dt / 0.07));
      swing += dt * (0.6 + 2.2 * ear.level);
      flash *= Math.exp(-dt * 12);
      aim(t);
      // More beams the louder it is.
      for (let k = 0; k < BEAMS; k++) {
        const order = (k * 5) % BEAMS;
        on[k] = smooth(order / BEAMS - 0.05, order / BEAMS + 0.1, 0.3 + ear.level * 0.9);
      }
      const a = LASER[color];
      const b = LASER[(color + 2) % LASER.length];
      const power = 0.45 + 0.6 * ear.swell + 0.7 * ear.kick;
      const haze = 0.03 + 0.06 * ear.level;
      const inv = 1 / width;
      for (const i of lit) {
        const px = pos[i * 2];
        const py = pos[i * 2 + 1];
        let A = 0;
        let Bv = 0;
        for (let k = 0; k < BEAMS; k++) {
          if (on[k] < 0.01) continue;
          const rx = px - ox[k];
          const ry = py - oy[k];
          const along = rx * dx[k] + ry * dy[k];
          if (ray[k] && along < 0) continue;
          const d = (rx * dy[k] - ry * dx[k]) * inv;
          if (d > 3 || d < -3) continue;
          const v = Math.exp(-d * d) * on[k];
          if (k % 2) Bv += v;
          else A += v;
        }
        if (A > 0.003) put(i, a, Math.min(1.4, A) * power);
        if (Bv > 0.003) put(i, b, Math.min(1.4, Bv) * power);
        // The beam's hot core.
        const core = Math.max(A, Bv);
        if (core > 0.6) put(i, WHITE, (core - 0.6) * 0.5 * power);
        put(i, a, haze);
        if (flash > 0.02) put(i, WHITE, flash * 0.28);
      }
    }
  };
}

// ---------- Aurora ----------

/**
 * Northern lights over the yard. Curtains of light hang across it with a bright lower edge that
 * waves and folds, and rays that stream up from it. The music makes them dance: louder, they
 * reach higher and ripple faster; the bass turns their edge from green to crimson, the treble
 * their tops from violet to ice blue, and stars twinkle over them with it. Every beat sends a
 * surge of light running across the curtains, from one side and then the other. Under the edge,
 * the ground glows with their reflection.
 */
export function aurora(r: Room): Look {
  const { stage, lit } = r;
  const pos = stage.positions;
  const W = Math.max(1, r.maxX - r.minX);
  const H = Math.max(1, r.maxY - r.minY);
  const noise = new Noise(seededRandom(7));
  const u = new Float32Array(lit.length);
  const h = new Float32Array(lit.length);
  const seed = new Float32Array(lit.length);
  lit.forEach((i, k) => {
    u[k] = (pos[i * 2] - r.minX) / W;
    h[k] = (r.maxY - pos[i * 2 + 1]) / H;
    seed[k] = Math.random();
  });
  // The curtains' edge, folds and rays across the yard, worked out per column of the yard.
  const COLS = 160;
  const edge = new Float32Array(COLS + 1);
  const fold = new Float32Array(COLS + 1);
  const rays = new Float32Array(COLS + 1);
  const surges: { at: number; dir: number }[] = [];
  let flow = 0;
  let reach = 0.3;
  const TINTS = 32;
  const tint: Rgb[] = Array.from({ length: TINTS + 1 }, () => [0, 0, 0]);
  /** The colors follow the bass and the treble slowly, so the curtains change color, not flicker. */
  let warm = 0;
  let cold = 0;


  return {
    draw(dt, ear, put) {
      const t = ear.clock;
      flow += dt * (0.12 + 0.9 * ear.level + 0.5 * ear.kick);
      reach += (0.2 + 0.7 * ear.level + 0.3 * ear.kick - reach) * (1 - Math.exp(-dt / 0.15));
      warm += (ear.bass - warm) * (1 - Math.exp(-dt / 1.5));
      cold += (ear.treble - cold) * (1 - Math.exp(-dt / 1.5));
      if (ear.beat) surges.push({ at: t, dir: ear.beats % 2 ? 1 : -1 });
      while (surges.length && t - surges[0].at > 1.2) surges.shift();
      for (let c = 0; c <= COLS; c++) {
        const x = c / COLS;
        edge[c] = 0.12 + 0.45 * (0.5 + 0.5 * noise.n2(x * 1.7, flow * 0.3)) + 0.1 * noise.n2(x * 4.5 + 7, flow * 0.9) * (0.4 + ear.level);
        fold[c] = 0.3 + 0.7 * clamp01(0.5 + 0.9 * noise.n2(x * 3.1 + 3, flow * 0.45));
        rays[c] = clamp01(0.5 + 1.1 * noise.n2(x * 26 + 11, flow * 1.4)) ** 2;
        // Each surge: a band of light running across.
        for (const s of surges) {
          const front = (t - s.at) / 0.7;
          const d = ((s.dir > 0 ? x : 1 - x) - front) / 0.07;
          if (d > -3 && d < 3) fold[c] += 1.4 * Math.exp(-d * d) * (1 - (t - s.at) / 1.2);
        }
      }
      // Up the curtain, the colors go round the wheel (never through grey): green at the edge,
      // teal, blue and violet, to pink at the top, or on to crimson with heavy bass. The treble
      // keeps the middle cooler.
      const top = 0.5 + 0.12 * smooth(0.3, 0.85, warm) - 0.08 * smooth(0.3, 0.8, cold);
      const drift = 0.03 * Math.sin(flow * 0.15);
      for (let s = 0; s <= TINTS; s++) tint[s] = hsv(0.37 + drift + (s / TINTS) * top);
      const low = tint[0];
      const bright = 0.7 + 1.2 * ear.level;
      for (let k = 0; k < lit.length; k++) {
        const i = lit[k];
        const ck = Math.min(COLS, Math.max(0, Math.round(u[k] * COLS)));
        const e = edge[ck];
        const d = h[k] - e;
        const f = fold[ck] * bright;
        if (d >= 0) {
          // Above the edge: rays that fade upward, taller with the music.
          const up = Math.exp(-d / reach) * (0.3 + 0.7 * rays[ck]);
          put(i, tint[Math.round(clamp01(d / (reach * 1.5)) * TINTS)], up * f);
          // Stars over the curtains, twinkling with the treble.
          if (d > reach * 1.2) {
            const tw = Math.max(0, Math.sin(t * (1.5 + seed[k] * 3) + seed[k] * 40)) ** 40;
            if (tw > 0.01) put(i, [0.85, 0.9, 1], tw * (0.15 + 0.6 * ear.treble));
          }
        } else {
          // Under it: the ground glows with the curtains' light.
          put(i, low, 0.1 * f + 0.3 * f * Math.exp(-((d / 0.06) ** 2)));
        }
        // The edge itself, the brightest line.
        const g = d / 0.035;
        if (g > -3 && g < 3) put(i, mix(low, WHITE, 0.2), f * Math.exp(-g * g));
      }
    }
  };
}

export const LOOKS = { ripple, spectrum, fountains, lasers, aurora } as const;
export type LookId = keyof typeof LOOKS;
