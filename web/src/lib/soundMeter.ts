// Sound Waves on the phone: what the microphone hears, turned into what the lights need (a
// SoundSample, see shared/sound.ts). Each part of the sound is read against what was heard
// lately, so the music's rises and falls fill the scale whatever the phone's microphone, and then
// scaled by how loud the sound really is: soft music or talking moves the lights a little, music
// played loud moves them fully, and the hum of a quiet room stays dark. The admin sets how loud
// counts as loud, or that the volume does not count (auto; see SoundTuning).

import { clamp01, smooth } from '../../../shared/color.ts';
import { DEFAULT_SOUND_TUNING, SOUND_BANDS, VOICE_HZ, type SoundSample, type SoundTuning } from '../../../shared/sound.ts';

/** The scale's span: a sound this many dB under the loudest heard lately reads 0. */
const SPAN_DB = 18;
/** The loudest heard lately falls back this fast (dB a second), so a softer song soon fills the scale too. */
const PEAK_FALL = 3;
/** The room's hum (the quietest heard lately) creeps up this fast while it is louder (dB a second)… */
const FLOOR_RISE = 0.8;
/** …and the scale's top stays at least this far over it, so the hum alone lights little. */
const ABOVE_FLOOR = 12;
/**
 * How loud the sound really is (dBFS, the microphone's own level): under this (a quiet room),
 * nothing reads at all, so a phone lying in a silent room leaves the lights dark however small
 * the hum. Over it the scale opens gradually with the volume, fully by loudDb.
 */
const QUIET_DB = -66;
/** Auto: the scale opens fully this little over a quiet room, so any sound fills it. */
const AUTO_OPEN_DB = 12;

/**
 * The volume (dBFS) that moves the lights fully. Sensitivity 0: only music played very loud
 * (-14 dBFS); 40 (the default): -32; 100: soft music (-59).
 */
export function loudDb(t: SoundTuning): number {
  return t.auto ? QUIET_DB + AUTO_OPEN_DB : -14 - 0.45 * Math.min(100, Math.max(0, t.sensitivity));
}

/** One part of the sound (loudness, bass or treble) on a 0..1 scale against what it heard lately. */
export class Gauge {
  private peak: number | null = null;
  private floor: number | null = null;

  /** `db`: the sound now; `dt`: seconds since the last reading. */
  read(db: number, dt: number): number {
    if (!Number.isFinite(db)) db = -160;
    this.floor = this.floor == null ? db : db < this.floor ? this.floor + (db - this.floor) * Math.min(1, dt / 0.15) : this.floor + FLOOR_RISE * dt;
    this.peak = Math.max(db, this.floor + ABOVE_FLOOR, (this.peak ?? db) - PEAK_FALL * dt);
    return clamp01(1 + (db - this.peak) / SPAN_DB) ** 1.3;
  }
}

/** A beat (a kick in the bass) needs the bass this many dB over its recent average, and rising. */
const BEAT_RISE_DB = 4;
/** Beats come no closer together than this (seconds). */
const BEAT_GAP = 0.25;

/** Readings of the microphone, each a SoundSample for the lights. */
export class SoundMeter {
  private level = new Gauge();
  private bass = new Gauge();
  private treble = new Gauge();
  private bands = Array.from({ length: SOUND_BANDS }, () => new Gauge());
  private bassAverage: number | null = null;
  private lastBass = -160;
  private lastBeat = -Infinity;
  private last: number | null = null;
  /** The last pitch heard: it stays while there is none (a pause, a drum). */
  private pitch = 0.4;
  /** How the volume counts: it can change while listening. */
  tuning: SoundTuning = DEFAULT_SOUND_TUNING;

  /**
   * The loudness, the bass, the treble and the spectrum's bands now, in dB, at `t` seconds, and
   * the pitch in the voice's range (see voicePitch; null: none now).
   */
  step(levelDb: number, bassDb: number, trebleDb: number, bandDbs: ArrayLike<number>, t: number, pitch: number | null = null): SoundSample {
    const dt = this.last == null ? 1 / 30 : Math.min(0.5, Math.max(0.001, t - this.last));
    this.last = t;
    const heard = smooth(QUIET_DB, loudDb(this.tuning), levelDb);
    const level = this.level.read(levelDb, dt) * heard;
    const bass = this.bass.read(bassDb, dt) * heard;
    const treble = this.treble.read(trebleDb, dt) * heard;
    const bands = this.bands.map((g, k) => Math.round(g.read(bandDbs[k] ?? -160, dt) * heard * 100) / 100);
    const b = Number.isFinite(bassDb) ? bassDb : -160;
    const average = (this.bassAverage ??= b);
    const beat = bass > 0.45 && b - average > BEAT_RISE_DB && b > this.lastBass + 1 && t - this.lastBeat > BEAT_GAP;
    if (beat) this.lastBeat = t;
    this.bassAverage = average + (b - average) * Math.min(1, dt / 0.5);
    this.lastBass = b;
    if (pitch != null && heard > 0.05) this.pitch = pitch;
    return { level, bass, treble, bands, beat, pitch: Math.round(this.pitch * 1000) / 1000 };
  }
}

/** The power of a band of an analyser's frequency bins (dB each), summed, in dB. */
export function bandDb(bins: Float32Array, sampleRate: number, fftSize: number, lowHz: number, highHz: number): number {
  const hz = sampleRate / fftSize;
  const from = Math.max(1, Math.floor(lowHz / hz));
  const to = Math.min(bins.length - 1, Math.ceil(highHz / hz));
  let power = 0;
  for (let k = from; k <= to; k++) if (Number.isFinite(bins[k])) power += 10 ** (bins[k] / 10);
  return power > 0 ? 10 * Math.log10(power) : -160;
}

/**
 * Where the strongest sound in the voice's range (VOICE_HZ) is, 0..1 on a scale of notes, from
 * an analyser's frequency bins (dB each); null when there is next to nothing there. Each bin
 * counts by its power squared, so the loudest notes lead: a voice's own note, or its strongest
 * harmonic, rather than the hiss around it.
 */
export function voicePitch(bins: Float32Array, sampleRate: number, fftSize: number): number | null {
  const hz = sampleRate / fftSize;
  const [lo, hi] = VOICE_HZ;
  const from = Math.max(1, Math.floor(lo / hz));
  const to = Math.min(bins.length - 1, Math.ceil(hi / hz));
  let sum = 0;
  let at = 0;
  let peak = -Infinity;
  for (let k = from; k <= to; k++) if (Number.isFinite(bins[k])) peak = Math.max(peak, bins[k]);
  if (!(peak > -100)) return null;
  for (let k = from; k <= to; k++) {
    if (!Number.isFinite(bins[k])) continue;
    // Against the loudest bin, so the numbers stay small: power squared is 10^(dB / 5).
    const w = 10 ** ((bins[k] - peak) / 5);
    sum += w;
    at += w * Math.log(Math.max(lo, Math.min(hi, k * hz)) / lo);
  }
  return sum > 0 ? Math.min(1, Math.max(0, at / sum / Math.log(hi / lo))) : null;
}

/** The loudness of a stretch of samples (-1..1), in dB. */
export function rmsDb(samples: Float32Array): number {
  let sum = 0;
  for (let i = 0; i < samples.length; i++) sum += samples[i] * samples[i];
  const rms = Math.sqrt(sum / Math.max(1, samples.length));
  return rms > 0 ? 20 * Math.log10(rms) : -160;
}
