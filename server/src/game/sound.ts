import type { Stage } from '../../../shared/layout.ts';
import { VOLUME_STOPS, SOUND_BANDS, isSoundVisual, type SoundSample, type SoundVisual } from '../../../shared/sound.ts';
import { Yard } from './kit.ts';
import { LOOKS, room, type Ear, type Look, type LookId, type Put } from './soundLooks.ts';
import type { Game } from './types.ts';

// Sound Waves: the lights as a music visualizer. The player's phone listens through its
// microphone and sends what it hears (see shared/sound.ts); the yard plays it in one of several
// looks (soundLooks.ts), picked on the phone. Mix moves from one look to the next on a beat every
// half a minute. A new look fades in over the last.
//
// Until the phone sends sound, the yard plays a soft, slow groove of its own, so a look can be
// seen (and picked) before the microphone is on. Nothing is ever dark: a deep indigo glow under
// every look breathes with the music.

/** How fast the level follows the sound: up quickly, down more slowly (time constants, seconds). */
const ATTACK = 0.035;
const RELEASE = 0.16;
/** The fast level (Ear.fast): up at once, down quickly, so it keeps the music's little changes. */
const FAST_ATTACK = 0.012;
const FAST_RELEASE = 0.05;
/** The pitch glides over about this long. */
const PITCH_GLIDE = 0.04;
/** The spectrum's bars fall back a little more slowly, so they can be read. */
const BAND_RELEASE = 0.12;
/** The music's average level follows over this long. */
const AVERAGE = 1.2;
/** A beat's punch fades over about this long (1/rate). */
const KICK_FADE = 13;
/** Sound older than this is gone: the level falls away. */
const STALE = 0.4;
/** With no sound for this long, the yard plays its own soft groove, waiting for music. */
const WAITING_AFTER = 1.5;
/** The waiting groove's beat (seconds). */
const WAITING_BEAT = 0.8;
/** A new look fades in over this long. */
const FADE = 0.8;
/** Mix: a new look after this long, on a beat (or after the longer time, beat or not). */
const MIX_AFTER = 28;
const MIX_AT_MOST = 40;
/** The glow under it all. */
const AMBIENT = 0.05;

const ORDER = Object.keys(LOOKS) as LookId[];

/**
 * Where the sound is in the spectrum, 0 (all bass) to 1 (all treble), from its bands: the pitch
 * for a page that sends none. `last` when there is no sound.
 */
function bandsPitch(bands: ArrayLike<number>, last: number): number {
  let sum = 0;
  let at = 0;
  for (let k = 0; k < bands.length; k++) {
    // Squared: the loudest bands count most.
    const w = bands[k] * bands[k];
    sum += w;
    at += w * k;
  }
  return sum > 0.01 ? at / sum / Math.max(1, bands.length - 1) : last;
}

export function soundGame(stage: Stage): Game & { sound(s: SoundSample): void } {
  const yard = new Yard(stage);
  const where = room(stage, yard);
  const playable = yard.lit.length > 0;
  const looks = new Map<LookId, Look>();
  const lookFor = (id: LookId) => {
    let l = looks.get(id);
    if (!l) looks.set(id, (l = LOOKS[id](where)));
    return l;
  };

  const ear: Ear = { clock: 0, level: 0, fast: 0, pitch: 0.4, average: 0, swell: 0, bass: 0, treble: 0, bands: new Float32Array(SOUND_BANDS), kick: 0, beat: false, beats: 0 };
  let heard: SoundSample | null = null;
  let heardAt = -Infinity;
  /** A beat came in since the last frame. */
  let beatDue: number | null = null;
  let nextWaitingBeat = 0;

  let picked: SoundVisual = 'ripple';
  let playing: LookId = 'ripple';
  let playingSince = 0;
  /** The look that gives way to the new one, and how far the new one has faded in. */
  let leaving: Look | null = null;
  let fade = 1;

  function show(id: LookId) {
    if (id === playing) return;
    leaving = lookFor(playing);
    fade = 0;
    playing = id;
    playingSince = ear.clock;
  }

  /** What the yard hears now: the phone's latest sound, or the waiting groove. */
  function listen(dt: number) {
    const t = ear.clock;
    const age = t - heardAt;
    const fresh = heard && age < STALE ? heard : null;
    let target: SoundSample = fresh ?? { level: 0, bass: 0, treble: 0, bands: [], beat: false };
    let beat: number | null = beatDue;
    beatDue = null;
    if (age > WAITING_AFTER) {
      // The waiting groove: a soft pulse on a slow beat, with a spectrum that leans low.
      if (t >= nextWaitingBeat) {
        nextWaitingBeat = t + WAITING_BEAT;
        beat = 0.45;
      }
      const p = ((t % WAITING_BEAT) / WAITING_BEAT) * Math.PI * 2;
      const pulse = 0.5 + 0.5 * Math.cos(p);
      const level = 0.22 + 0.18 * pulse ** 3;
      target = {
        level: Math.max(target.level, level),
        bass: 0.3 + 0.3 * pulse ** 3,
        treble: 0.2,
        bands: Array.from({ length: SOUND_BANDS }, (_, k) => (0.5 - k * 0.04) * (0.55 + 0.45 * Math.sin(t * (0.9 + k * 0.37) + k * 1.7) ** 2) + 0.15 * pulse ** 3 * (k < 3 ? 1 : 0)),
        beat: false
      };
    }
    const follow = (v: number, want: number, release: number) => v + (want - v) * (1 - Math.exp(-dt / (want > v ? ATTACK : release)));
    ear.level = follow(ear.level, target.level, RELEASE);
    ear.fast += (target.level - ear.fast) * (1 - Math.exp(-dt / (target.level > ear.fast ? FAST_ATTACK : FAST_RELEASE)));
    ear.pitch += ((target.pitch ?? bandsPitch(target.bands, ear.pitch)) - ear.pitch) * (1 - Math.exp(-dt / PITCH_GLIDE));
    ear.average += (ear.level - ear.average) * (1 - Math.exp(-dt / AVERAGE));
    ear.swell = Math.min(1.2, 0.55 * ear.level + 1.5 * Math.max(0, ear.level - ear.average));
    ear.bass = follow(ear.bass, target.bass, RELEASE);
    ear.treble = follow(ear.treble, target.treble, 0.08);
    for (let k = 0; k < SOUND_BANDS; k++) ear.bands[k] = follow(ear.bands[k], target.bands[k] ?? 0, BAND_RELEASE);
    ear.kick *= Math.exp(-dt * KICK_FADE);
    ear.beat = beat != null;
    if (beat != null) {
      ear.beats++;
      ear.kick = Math.max(ear.kick, beat);
    }
  }

  return {
    id: 'sound',
    sound(s) {
      heard = s;
      heardAt = ear.clock;
      if (s.beat) beatDue = Math.max(beatDue ?? 0, 0.55 + 0.45 * s.bass);
    },
    input() {},

    setting(id, value) {
      if (id !== 'visual' || !isSoundVisual(value)) return;
      picked = value;
      if (value !== 'mix') show(value);
    },

    update(dt, frame) {
      ear.clock += dt;
      yard.begin(frame);
      if (!playable) return;
      listen(dt);
      if (picked === 'mix') {
        const on = ear.clock - playingSince;
        if ((on > MIX_AFTER && ear.beat) || on > MIX_AT_MOST) show(ORDER[(ORDER.indexOf(playing) + 1) % ORDER.length]);
      }
      const floor = AMBIENT * (1 + 1.5 * ear.average);
      for (const i of yard.lit) yard.add(i, VOLUME_STOPS[0], floor);
      fade = Math.min(1, fade + dt / FADE);
      const into = (k: number): Put => (i, c, a) => yard.add(i, c, a * k);
      if (leaving) {
        leaving.draw(dt, ear, into(1 - fade));
        if (fade >= 1) leaving = null;
      }
      lookFor(playing).draw(dt, ear, fade >= 1 ? (i, c, a) => yard.add(i, c, a) : into(fade));
    },

    status() {
      if (!playable) return { phase: 'setup', message: 'Add some lights in Layout first.', score: 0, lives: null, goal: null };
      const hearing = ear.clock - heardAt < 1;
      return {
        phase: 'listen',
        message: hearing ? 'The yard is dancing to your music!' : 'Turn on the microphone and play some music near your phone.',
        score: 0,
        lives: null,
        goal: null,
        sound: { visual: picked, playing, hearing }
      };
    }
  };
}
