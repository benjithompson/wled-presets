import type { GameArea } from '../../shared/layout.ts';
import { FRAME_RATE, type LightControls, type Settings } from '../../shared/types.ts';
import type { Db } from './db.ts';
import { DEFAULT_LINE, type LineSettings } from '../../shared/line.ts';
import { cleanSoundTuning, type SoundTuning } from '../../shared/sound.ts';
import { cleanSchedule, type LightSchedule } from '../../shared/schedule.ts';
import { SCENE_TRANSITION_SECONDS, TRANSITION_CHOICES, type SceneTransition, type SceneTransitionChoice } from '../../shared/transitions.ts';

// Keys match v1 where the concept existed.
export const KEY = {
  title: 'siteTitle',
  subtitle: 'siteSubtitle',
  showColors: 'showColors',
  defaultScene: 'defaultPresetId',
  revertMinutes: 'revertTimeout',
  subnets: 'discoverySubnets',
  currentScene: 'currentPresetId',
  currentColor: 'currentColor',
  /** The color theme the current scene plays in (a palette id), or '' for its own colors. */
  currentTheme: 'currentTheme',
  revertAt: 'revertAt',
  gameArea: 'gameArea',
  hiddenGames: 'hiddenGames',
  soundTuning: 'soundTuning',
  line: 'lineSettings',
  lightsOff: 'lightsOff',
  brightness: 'lightsBrightness',
  sceneTransition: 'sceneTransition',
  sceneTransitionSeconds: 'sceneTransitionSeconds',
  maxFps: 'lightsMaxFps',
  debugHa: 'debugHa',
  schedule: 'lightSchedule',
  /** When the schedule's time that acted last was (ISO); '' or none: act on the latest one as the schedule says (just saved or never run). */
  scheduleApplied: 'lightScheduleApplied',
  scheduleHeld: 'lightScheduleHeld',
  /** '1' from the schedule's off until its on (or an admin's switch): visitors can wake the lights. */
  scheduleNight: 'lightScheduleNight',
  /** The lights the schedule's off holds in a look of their own (see Lights.scheduleOff): id -> ScheduleAction. */
  scheduleLooks: 'lightScheduleLooks'
} as const;

/** What a new install does between scenes: a short crossfade. */
export const DEFAULT_SCENE_TRANSITION: SceneTransitionChoice = 'fade';

const isSceneTransition = (v: unknown): v is SceneTransitionChoice => v === 'none' || TRANSITION_CHOICES.some((t) => t.id === v);

/** How long a scene transition takes: a number in range, else the default. */
export function sceneTransitionSeconds(v: unknown): number {
  const n = typeof v === 'number' ? v : parseFloat(String(v ?? ''));
  if (!Number.isFinite(n)) return SCENE_TRANSITION_SECONDS.default;
  return Math.min(SCENE_TRANSITION_SECONDS.max, Math.max(SCENE_TRANSITION_SECONDS.min, Math.round(n * 10) / 10));
}

/** The transition between scenes someone picks, or null when they change at once. */
export function sceneTransitionOf(s: Pick<Settings, 'sceneTransition' | 'sceneTransitionSeconds'>): SceneTransition | null {
  return s.sceneTransition === 'none' ? null : { type: s.sceneTransition, seconds: s.sceneTransitionSeconds };
}

/** A frame rate limit: a whole number in FRAME_RATE's range, else the default. */
export function frameRate(v: unknown): number {
  const n = v === '' || v == null ? NaN : Number(v);
  return Number.isInteger(n) && n >= FRAME_RATE.min && n <= FRAME_RATE.max ? n : FRAME_RATE.default;
}

export const DEFAULT_TITLE = 'Lights';
export const DEFAULT_SUBTITLE = 'Tap a color or a scene.';

export function readSettings(db: Db): Settings {
  let subnets: string[] = [];
  try {
    const parsed = JSON.parse(db.getSetting(KEY.subnets) || '[]');
    if (Array.isArray(parsed)) subnets = parsed.map(String);
  } catch {
    /* ignore */
  }
  return {
    siteTitle: db.getSetting(KEY.title) || DEFAULT_TITLE,
    siteSubtitle: db.getSetting(KEY.subtitle) ?? DEFAULT_SUBTITLE,
    showColors: db.getSetting(KEY.showColors) !== '0',
    defaultSceneId: db.getSetting(KEY.defaultScene) || null,
    revertMinutes: Math.max(0, parseInt(db.getSetting(KEY.revertMinutes) || '0', 10) || 0),
    discoverySubnets: subnets,
    sceneTransition: isSceneTransition(db.getSetting(KEY.sceneTransition)) ? (db.getSetting(KEY.sceneTransition) as SceneTransitionChoice) : DEFAULT_SCENE_TRANSITION,
    sceneTransitionSeconds: sceneTransitionSeconds(db.getSetting(KEY.sceneTransitionSeconds)),
    maxFps: frameRate(db.getSetting(KEY.maxFps)),
    debugHa: db.getSetting(KEY.debugHa) === '1'
  };
}

export function writeSettings(db: Db, s: Settings) {
  db.setSetting(KEY.title, s.siteTitle);
  db.setSetting(KEY.subtitle, s.siteSubtitle);
  db.setSetting(KEY.showColors, s.showColors ? '1' : '0');
  db.setSetting(KEY.defaultScene, s.defaultSceneId ?? '');
  db.setSetting(KEY.revertMinutes, s.revertMinutes);
  db.setSetting(KEY.subnets, JSON.stringify(s.discoverySubnets));
  db.setSetting(KEY.sceneTransition, s.sceneTransition);
  db.setSetting(KEY.sceneTransitionSeconds, sceneTransitionSeconds(s.sceneTransitionSeconds));
  db.setSetting(KEY.maxFps, frameRate(s.maxFps));
  db.setSetting(KEY.debugHa, s.debugHa ? '1' : '0');
}

/** A v1 install had a hard-coded page title. Keep it, so the public page looks the same after upgrade. */
export function migrateV1Settings(db: Db) {
  if (db.getSetting(KEY.title) == null && !db.isEmpty()) {
    db.setSetting(KEY.title, 'Christmas Lights');
    db.setSetting(KEY.subtitle, 'Tap a color or preset.');
  }
}

/** The part of the yard that games use (see GameArea). Null: all of it. */
export function readGameArea(db: Db): GameArea | null {
  try {
    const v = JSON.parse(db.getSetting(KEY.gameArea) || 'null');
    return v && typeof v === 'object' ? (v as GameArea) : null;
  } catch {
    return null;
  }
}

export function writeGameArea(db: Db, area: GameArea | null) {
  db.setSetting(KEY.gameArea, area ? JSON.stringify(area) : '');
}

/**
 * A game area as it is kept: only what leaves something out (or, for one game, changes
 * something), for objects in the layout and games in the catalog. Null when it changes nothing.
 */
export function cleanGameArea(input: GameArea | null | undefined, objects: Iterable<string>, games: Iterable<string>): GameArea | null {
  if (!input) return null;
  const ids = new Set(objects);
  const known = new Set(games);
  const keep = <T>(r: Record<string, T> | undefined, used: (v: T) => boolean) => Object.fromEntries(Object.entries(r ?? {}).filter(([id, v]) => ids.has(id) && used(v)));
  const own = Object.fromEntries(
    Object.entries(input.games ?? {})
      .filter(([id]) => known.has(id))
      .map(([id, g]) => [id, keep(g, (v) => typeof v === 'boolean')] as const)
      .filter(([, g]) => Object.keys(g).length > 0)
  );
  const area: GameArea = {
    exclude: [...new Set(input.exclude ?? [])].filter((id) => ids.has(id)),
    skip: keep(input.skip, (v) => v.length > 0),
    trim: keep(input.trim, ([a, b]) => a > 0 || b > 0),
    ...(Object.keys(own).length ? { games: own } : {})
  };
  return area.exclude!.length || Object.keys(area.skip!).length || Object.keys(area.trim!).length || area.games ? area : null;
}

/** Games an admin hid from visitors (by id). They stay in the catalog: admins can still play them. */
export function readHiddenGames(db: Db): string[] {
  try {
    const v = JSON.parse(db.getSetting(KEY.hiddenGames) || '[]');
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

export function writeHiddenGames(db: Db, ids: string[]) {
  db.setSetting(KEY.hiddenGames, JSON.stringify(ids));
}

/** How Sound Waves reads the volume (see SoundTuning). */
export function readSoundTuning(db: Db): SoundTuning {
  try {
    return cleanSoundTuning(JSON.parse(db.getSetting(KEY.soundTuning) || '{}'));
  } catch {
    return cleanSoundTuning(null);
  }
}

export function writeSoundTuning(db: Db, t: SoundTuning) {
  db.setSetting(KEY.soundTuning, JSON.stringify(t));
}

/** The line for the lights (see shared/line.ts). On by default: the site may be open to anyone. */
export function readLineSettings(db: Db): LineSettings {
  try {
    const v = JSON.parse(db.getSetting(KEY.line) || '{}');
    return { ...DEFAULT_LINE, ...(v && typeof v === 'object' ? v : {}) };
  } catch {
    return { ...DEFAULT_LINE };
  }
}

export function writeLineSettings(db: Db, s: LineSettings) {
  db.setSetting(KEY.line, JSON.stringify(s));
}

/** The admin's power and brightness switches (see LightControls). */
export function readLightControls(db: Db): LightControls {
  const parse = (key: string) => {
    try {
      return JSON.parse(db.getSetting(key) || 'null');
    } catch {
      return null;
    }
  };
  const off = parse(KEY.lightsOff);
  const b = parse(KEY.brightness);
  const level = (v: unknown) => (typeof v === 'number' && v >= 1 && v <= 100 ? Math.round(v) : null);
  const devices: Record<string, number> = {};
  if (b && typeof b.devices === 'object') for (const [id, v] of Object.entries(b.devices ?? {})) if (level(v) != null) devices[id] = level(v)!;
  return { off: Array.isArray(off) ? off.filter((x): x is string => typeof x === 'string') : [], brightness: { all: level(b?.all), devices } };
}

export function writeLightControls(db: Db, c: LightControls) {
  db.setSetting(KEY.lightsOff, JSON.stringify(c.off));
  db.setSetting(KEY.brightness, JSON.stringify(c.brightness));
}

/** The lights' schedule (see shared/schedule.ts). Off by default. */
export function readSchedule(db: Db): LightSchedule {
  try {
    return cleanSchedule(JSON.parse(db.getSetting(KEY.schedule) || 'null'));
  } catch {
    return cleanSchedule(null);
  }
}

export function writeSchedule(db: Db, s: LightSchedule) {
  db.setSetting(KEY.schedule, JSON.stringify(cleanSchedule(s)));
}
