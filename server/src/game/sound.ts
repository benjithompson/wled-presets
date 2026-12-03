import type { Stage } from '../../../shared/layout.ts';
import { clamp01, mix, smooth, WHITE, type Rgb } from '../../../shared/color.ts';
import { volumeColor, VOLUME_STOPS, type SoundSample } from '../../../shared/sound.ts';
import { Yard } from './kit.ts';
import type { Game } from './types.ts';

// Sound Waves: the lights as a music visualizer. The player's phone listens through its
// microphone and sends what it hears (see shared/sound.ts); the yard plays it.
//
// The first look, Ripple: the sound pours out of the middle of the yard as a wave that rolls
// outward, so every LED shows what was heard a moment ago, longer ago the farther out it is. The
// wave's color is the volume (deep indigo when quiet, through blue, cyan and magenta, to orange and
// a white-hot gold at the loudest), and its brightness the swell: a hit louder than the music
// around it rolls out as a bright ring, and each beat sends a white-edged shockwave after it. On its
// way out the wave spends itself: past the middle it thins and breaks up into glitter, sparks in
// its colors that flash and fade, so the edges of the yard sparkle with what the middle played.
// Nothing is ever dark: a deep indigo glow under it all breathes with the music.

/** Seconds for the wave to roll from the middle to the farthest LED. */
const TRAVEL = 1.5;
/** The wave's memory: one sample this often. */
const STEP = 1 / 120;
/** How fast the level follows the sound: up quickly, down more slowly (time constants, seconds). */
const ATTACK = 0.035;
const RELEASE = 0.16;
/** The music's average level (the swell is the level above it) follows over this long. */
const AVERAGE = 1.2;
/** A beat's shockwave fades over about this long (1/rate). */
const KICK_FADE = 13;
/** Sound older than this is gone: the level falls away. */
const STALE = 0.4;
/** With no sound for this long, the yard breathes slow ripples, waiting for music. */
const WAITING_AFTER = 1.5;
/** Glitter: sparks a second per LED at a full wave, and how fast a spark fades. */
const SPARK_RATE = 9;
const SPARK_FADE = 7;
/** The glow under it all. */
const AMBIENT = 0.05;

/** The volume's colors, ready for every LED (see volumeColor). */
const SHADES = 64;
const SHADE: Rgb[] = Array.from({ length: SHADES + 1 }, (_, k) => volumeColor(k / SHADES));
const shade = (v: number) => SHADE[Math.round(clamp01(v) * SHADES)];

export function soundGame(stage: Stage): Game & { sound(s: SoundSample): void } {
  const yard = new Yard(stage);
  const pos = stage.positions;
  const lit = yard.lit;
  const playable = lit.length > 0;

  // The middle of the lights, and each LED's distance from it: 0 for the nearest LED (the middle
  // itself may have none, between the roof and the bushes), 1 for the farthest.
  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  for (const i of lit) {
    minX = Math.min(minX, pos[i * 2]);
    maxX = Math.max(maxX, pos[i * 2]);
    minY = Math.min(minY, pos[i * 2 + 1]);
    maxY = Math.max(maxY, pos[i * 2 + 1]);
  }
  const cx = (minX + maxX) / 2;
  const cy = (minY + maxY) / 2;
  const away = new Float32Array(lit.length);
  let near = Infinity;
  let far = 0;
  lit.forEach((i, k) => {
    away[k] = Math.hypot(pos[i * 2] - cx, pos[i * 2 + 1] - cy);
    near = Math.min(near, away[k]);
    far = Math.max(far, away[k]);
  });
  for (let k = 0; k < away.length; k++) away[k] = (away[k] - near) / Math.max(1e-6, far - near);

  // The wave's memory, newest at `head`: the level (its color), the swell (its brightness) and
  // the beats' shockwaves, as they left the middle.
  const size = Math.ceil(TRAVEL / STEP) + 4;
  const colorAt = new Float32Array(size);
  const swellAt = new Float32Array(size);
  const kickAt = new Float32Array(size);
  let head = 0;
  let due = 0;

  // Glitter, per LED: how bright its spark is now, the volume it carries and how white it is.
  const spark = new Float32Array(lit.length);
  const sparkColor = new Float32Array(lit.length);
  const sparkWhite = new Float32Array(lit.length);

  let clock = 0;
  /** The last sound heard, and when. */
  let heard: SoundSample | null = null;
  let heardAt = -Infinity;
  let level = 0;
  let average = 0;
  let treble = 0;
  let kick = 0;

  /** The memory `delay` seconds back, between samples. */
  function back(a: Float32Array, delay: number) {
    const t = delay / STEP;
    const k = Math.floor(t);
    const f = t - k;
    const i0 = (head - k + size * 2) % size;
    const i1 = (i0 - 1 + size) % size;
    return a[i0] + (a[i1] - a[i0]) * f;
  }

  function listen(dt: number) {
    const age = clock - heardAt;
    const fresh = heard && age < STALE;
    let target = fresh ? heard!.level : 0;
    // Nothing heard for a while: slow ripples rise from the middle every few seconds.
    if (age > WAITING_AFTER) target = Math.max(target, 0.42 * (0.5 - 0.5 * Math.cos((clock * Math.PI * 2) / 3.2)) ** 3);
    level += (target - level) * (1 - Math.exp(-dt / (target > level ? ATTACK : RELEASE)));
    average += (level - average) * (1 - Math.exp(-dt / AVERAGE));
    treble += ((fresh ? heard!.treble : 0) - treble) * (1 - Math.exp(-dt / 0.08));
    kick *= Math.exp(-dt * KICK_FADE);
  }

  return {
    id: 'sound',
    sound(s) {
      heard = s;
      heardAt = clock;
      if (s.beat) kick = Math.max(kick, 0.55 + 0.45 * s.bass);
    },
    input() {},

    update(dt, frame) {
      clock += dt;
      yard.begin(frame);
      if (!playable) return;
      listen(dt);
      // The middle sends out what it hears now.
      const swell = Math.min(1.2, 0.55 * level + 1.5 * Math.max(0, level - average));
      for (due += dt; due >= STEP; due -= STEP) {
        head = (head + 1) % size;
        colorAt[head] = level;
        swellAt[head] = swell;
        kickAt[head] = kick;
      }
      const sparkKeep = Math.exp(-dt * SPARK_FADE);
      const sparkle = 0.55 + 0.9 * treble;
      const floor = AMBIENT * (1 + 1.5 * average);
      for (let k = 0; k < lit.length; k++) {
        const i = lit[k];
        const u = away[k];
        const delay = u * TRAVEL;
        const v = back(colorAt, delay);
        const s = back(swellAt, delay);
        const hit = back(kickAt, delay);
        // The wave is whole in the middle and thins on its way out, where glitter takes over.
        const whole = 1 - smooth(0.22, 0.82, u);
        const spent = 1 - 0.4 * u;
        const c = shade(v);
        yard.add(i, VOLUME_STOPS[0], floor);
        yard.add(i, c, s * whole * spent);
        if (hit > 0.02) yard.add(i, mix(c, WHITE, 0.55), hit * 0.85 * whole * spent);
        // Glitter: new sparks where the wave passes, the more the stronger it is there.
        const rate = (s * 0.9 + hit * 2.4) * smooth(0.12, 0.6, u) * (1 - 0.3 * u) * sparkle * SPARK_RATE;
        if (Math.random() < rate * dt) {
          const b = 0.6 + 0.4 * Math.random();
          if (b > spark[k]) {
            spark[k] = b;
            sparkColor[k] = v;
            sparkWhite[k] = 0.2 + 0.5 * Math.random() + 0.3 * hit;
          }
        }
        if (spark[k] > 0.01) {
          // Squared: a quick bright flash with a short tail, a glint rather than a glow.
          yard.add(i, mix(shade(sparkColor[k]), WHITE, Math.min(0.85, sparkWhite[k])), spark[k] * spark[k] * 1.1);
          spark[k] *= sparkKeep;
        } else spark[k] = 0;
      }
    },

    status() {
      if (!playable) return { phase: 'setup', message: 'Add some lights in Layout first.', score: 0, lives: null, goal: null };
      const hearing = clock - heardAt < 1;
      return {
        phase: 'listen',
        message: hearing ? 'The yard is dancing to your music!' : 'Turn on the microphone and play some music near your phone.',
        score: 0,
        lives: null,
        goal: null,
        sound: { visual: 'ripple', hearing }
      };
    }
  };
}
