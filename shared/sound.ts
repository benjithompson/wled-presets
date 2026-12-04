// Sound Waves: the lights as a music visualizer. The phone listens through its microphone and
// sends what it hears, many times a second (a SoundSample); the server draws it on the yard.

import { clamp01, hsv, type Rgb } from './color.ts';

/** How often the phone sends what it hears. */
export const SOUND_HZ = 30;

/** The spectrum's bands, low to high: SOUND_BANDS of them, each an equal step in pitch. */
export const SOUND_BANDS = 8;
/** Where the lowest band starts and the highest ends (Hz). */
export const SPECTRUM_HZ = [40, 12000] as const;

/**
 * The singing voice's range (Hz), E2 to C6: where the pitch is read (SoundSample.pitch), so a
 * voice going from low to high runs through every color.
 */
export const VOICE_HZ = [80, 1100] as const;

/** The edges of band k (Hz). */
export function bandEdges(k: number): [number, number] {
  const [lo, hi] = SPECTRUM_HZ;
  const at = (j: number) => lo * (hi / lo) ** (j / SOUND_BANDS);
  return [at(k), at(k + 1)];
}

/**
 * What the phone heard just now, each 0..1: against what it has heard lately, and scaled by how
 * loud it really is (soft sound stays low, loud music fills the scale; see SoundTuning): how loud, the bass and
 * the treble, the spectrum (SOUND_BANDS bands, low to high), and whether a beat (a kick in the
 * bass) just landed.
 */
export interface SoundSample {
  level: number;
  bass: number;
  treble: number;
  bands: number[];
  beat: boolean;
  /**
   * The pitch, 0 (VOICE_HZ's low end) to 1 (its high end): where the strongest sound in the
   * voice's range is, on a scale of notes. Left out by older pages.
   */
  pitch?: number;
}

/** A sound message from a browser, checked: null when it is not one. */
export function cleanSound(m: unknown): SoundSample | null {
  if (!m || typeof m !== 'object') return null;
  const s = m as Record<string, unknown>;
  const n = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? clamp01(v) : null);
  const level = n(s.level);
  const bass = n(s.bass);
  const treble = n(s.treble);
  if (level == null || bass == null || treble == null) return null;
  if (!Array.isArray(s.bands) || s.bands.length !== SOUND_BANDS) return null;
  const bands = s.bands.map(n);
  if (bands.some((b) => b == null)) return null;
  const pitch = n(s.pitch);
  return { level, bass, treble, bands: bands as number[], beat: s.beat === true, ...(pitch != null ? { pitch } : {}) };
}

/**
 * How the phone reads the volume (Admin → Games → Sound Waves). The phone's meter follows the
 * music's rises and falls either way; this says how much the volume itself counts.
 */
export interface SoundTuning {
  /** On: soft sound and loud music both fill the scale (the volume does not count). */
  auto: boolean;
  /**
   * Off auto: how loud the sound must be to move the lights fully, 0..100. Low: only music
   * played loud does; high: soft music does too.
   */
  sensitivity: number;
}

export const DEFAULT_SOUND_TUNING: SoundTuning = { auto: false, sensitivity: 40 };

/** Sound tuning from storage or a request: whatever is missing or wrong is the default. */
export function cleanSoundTuning(v: unknown): SoundTuning {
  const o = v && typeof v === 'object' ? (v as Record<string, unknown>) : {};
  const s = typeof o.sensitivity === 'number' && Number.isFinite(o.sensitivity) ? Math.round(Math.min(100, Math.max(0, o.sensitivity))) : DEFAULT_SOUND_TUNING.sensitivity;
  return { auto: typeof o.auto === 'boolean' ? o.auto : DEFAULT_SOUND_TUNING.auto, sensitivity: s };
}

/** What the phone needs to know about the visualizer (GameStatus.sound): it shows the microphone. */
export interface SoundPad {
  /** The look picked (see SOUND_VISUALS), and the one that plays now (not Mix). */
  visual: SoundVisual;
  playing: Exclude<SoundVisual, 'mix'>;
  /** Sound came in from this game's phone in the last moment. */
  hearing: boolean;
  /** How the phone reads the volume (set by the admin; the host adds it). */
  tuning?: SoundTuning;
}

/**
 * The looks the visualizer can play, and Mix, which moves from one to the next on a beat every
 * half a minute or so.
 */
export const SOUND_VISUALS = [
  { id: 'ripple', name: 'Ripple', about: 'Waves in the colors of your voice roll out from the middle' },
  { id: 'spectrum', name: 'Spectrum', about: 'Every object is a bar of the equalizer' },
  { id: 'fountains', name: 'Fountains', about: 'Light leaps from every object to the beat' },
  { id: 'lasers', name: 'Lasers', about: 'A laser show that changes on every beat' },
  { id: 'aurora', name: 'Aurora', about: 'Northern lights that dance to the music' },
  { id: 'mix', name: 'Mix', about: 'A new look every half a minute' }
] as const;

export type SoundVisual = (typeof SOUND_VISUALS)[number]['id'];
export const isSoundVisual = (id: string): id is SoundVisual => SOUND_VISUALS.some((v) => v.id === id);

/**
 * The volume's colors, quiet to loud: deep indigo, blue, cyan, violet, magenta, orange, and a
 * white-hot gold at the very top. Neighbouring stops are close in hue, so a mix between two is
 * never a grey.
 */
export const VOLUME_STOPS: Rgb[] = [
  [0.1, 0.01, 0.4],
  [0.02, 0.12, 1],
  [0, 0.75, 1],
  [0.4, 0.08, 1],
  [1, 0.02, 0.62],
  [1, 0.3, 0.02],
  [1, 0.78, 0.4]
];

/** A band's color: the bass red, through orange, yellow and green, to the treble's blue. */
export const bandColor = (k: number): Rgb => hsv((0.98 + (k / Math.max(1, SOUND_BANDS - 1)) * 0.7) % 1);
