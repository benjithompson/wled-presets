// The serenade: a slow, quiet show of nearly four minutes, built for whatever yard the layout has. Where
// the showcase dances to a beat, the serenade glides: nothing flashes or strobes, every change is
// a fade, and the light moves through the yard in all three directions — side to side, up and
// down, and from the house out to the street and back. Now and then the calm pace quickens for a
// moment (a color runs back along the roof, a breeze of light crosses the yard), so those who
// watch keep waiting for more.
//
// It plays in chapters, each with a look of its own, and shows both sides of the lights:
//
// - The whole yard as one 3-D picture: a starry sky, a tide of color rolling across the yard and
//   then toward the street, a nebula rising, snow, fireflies, a flock of starlings at dusk, rings
//   of red, green and gold. Each picture crosses into the next with a wipe that moves through the
//   yard (to the right, up, down, to the front, to the back, diagonally, out from the middle).
// - Canvases of color that set the mood: the night turns violet, the yard is painted blush, coral,
//   amber and plum, a summer night deepens to midnight.
// - Three times only, a spell: wisps of white stardust blow between the objects and along the
//   roofline like sand in the wind, and are gone.
// - Every object on its own: each comes alive in turn, takes a jewel color of its own, passes it
//   to its neighbour, spins snow round a tree, carries a lantern from the house to the street.
//
// Every object has its own layer (a lane), so the looks of one never cut into another's.
// Whole-yard pictures and bands of light play on the whole yard, so objects added later join in.
// Keep this file free of Node and DOM APIs.

import { defaultSettings, effectKey, YARD, type Direction, type EffectId, type EffectSettings } from './effects.ts';
import { activeLeds, buildStage, isLine, segmentLeds, type FixtureKind, type Layout } from './layout.ts';
import { newId, type BlendMode, type SeqClip, type SeqTrack, type Sequence } from './sequence.ts';
import { LedPlaces, type TransitionChoice } from './transitions.ts';

export const SERENADE_SECONDS = 229;

/** The chapters, by the second they start at. */
export const SERENADE_CHAPTERS = [
  { t: 0, label: 'First light' },
  { t: 18, label: 'Jewels' },
  { t: 38, label: 'Drifting light' },
  { t: 65, label: 'Tide' },
  { t: 87, label: 'Aurora' },
  { t: 107, label: 'Canvases' },
  { t: 129, label: 'Snowfall' },
  { t: 151, label: 'Fireflies' },
  { t: 171, label: 'Murmuration' },
  { t: 191, label: 'Christmas' },
  { t: 215, label: 'Goodnight' }
] as const;

const chapter = (label: (typeof SERENADE_CHAPTERS)[number]['label']) => SERENADE_CHAPTERS.find((c) => c.label === label)!.t;

/** Layers a sequence may have (see sequenceStore), less the serenade's own. */
const MAX_LANES = 64 - 5;

// ---------- The cast ----------

/** One object of the yard (or a segment of a line), and where it stands. */
interface Piece {
  /** The effect target: an object id, or "<line id>#<segment>". */
  key: string;
  name: string;
  kind: FixtureKind;
  /** Where its LEDs are on average, 0..1 across the yard: left to right, the ground up, the house out to the street. */
  x: number;
  y: number;
  z: number;
}

interface Cast {
  /** Every object, left to right. */
  all: Piece[];
  lines: Piece[];
  trees: Piece[];
  bushes: Piece[];
  /** Everything else on the ground: sunrises, bulbs, objects of your own design. */
  shapes: Piece[];
  /** The segments of the roof and lines, left to right: where a color walks along the house. */
  keys: Piece[];
  /** The yard in small parts: every object on the ground and every segment of a line (a line without segments whole). */
  parts: Piece[];
}

function castOf(layout: Layout): Cast {
  const stage = buildStage(layout);
  const places = new LedPlaces(stage);
  const all: Piece[] = [];
  const keys: Piece[] = [];
  const parts: Piece[] = [];
  const mean = (offset: number, idx: number[]) => {
    let x = 0;
    let y = 0;
    let z = 0;
    for (const i of idx) {
      x += places.ux[offset + i];
      y += places.uy[offset + i];
      z += places.uz[offset + i];
    }
    const n = idx.length || 1;
    return { x: x / n, y: y / n, z: z / n };
  };
  layout.fixtures.forEach((f, fi) => {
    const sf = stage.fixtures[fi];
    if (!sf || sf.count < 1) return;
    const on = activeLeds(f);
    const lit = Array.from({ length: sf.count }, (_, i) => i).filter((i) => on[i] ?? 1);
    if (!lit.length) return;
    const whole: Piece = { key: f.id, name: f.name || f.id, kind: f.kind, ...mean(sf.offset, lit) };
    all.push(whole);
    if (!isLine(f)) return void parts.push(whole);
    const had = keys.length;
    for (let k = 0; k < f.points.length - 1; k++) {
      if (f.skip?.includes(k)) continue;
      const { lo, hi } = segmentLeds(f, k);
      if (hi - lo + 1 < 6) continue;
      const idx = lit.filter((i) => i >= lo && i <= hi);
      if (idx.length) keys.push({ key: effectKey(f.id, k), name: `${f.name} ${k + 1}`, kind: f.kind, ...mean(sf.offset, idx) });
    }
    parts.push(...(keys.length > had ? keys.slice(had) : [whole]));
  });
  const byX = (a: Piece, b: Piece) => a.x - b.x || a.key.localeCompare(b.key);
  all.sort(byX);
  keys.sort(byX);
  const lines = all.filter((p) => p.kind === 'roof' || p.kind === 'line');
  return {
    all,
    lines,
    trees: all.filter((p) => p.kind === 'tree'),
    bushes: all.filter((p) => p.kind === 'bush'),
    shapes: all.filter((p) => !['roof', 'line', 'tree', 'bush'].includes(p.kind)),
    keys: keys.length >= 3 ? keys : lines.length ? lines : all,
    parts
  };
}

/** Outside in: the leftmost, the rightmost, the second from the left… */
function outsideIn<T>(list: T[]): T[] {
  const out: T[] = [];
  for (let i = 0, j = list.length - 1; i <= j; i++, j--) {
    out.push(list[i]);
    if (j !== i) out.push(list[j]);
  }
  return out;
}

/** From the house out to the street (what is lower comes first where they stand level). */
const backToFront = (list: Piece[]) => [...list].sort((a, b) => a.z - b.z || b.y - a.y || a.x - b.x);

/** Seconds between one object and the next when `n` take turns: `most`, or less so the turns fit in `span`. */
const stepOf = (n: number, most: number, span: number) => (n > 1 ? Math.min(most, span / (n - 1)) : 0);

/** How an object comes alive by its kind: a tree from the ground up, a bush from its heart, a line from its middle. */
const rise = (p: Piece): TransitionChoice => (p.kind === 'tree' ? 'wipeUp' : p.kind === 'bush' ? 'iris' : p.kind === 'roof' || p.kind === 'line' ? 'splitOut' : 'strings');
const fall = (p: Piece): TransitionChoice => (p.kind === 'tree' ? 'wipeDown' : p.kind === 'bush' ? 'irisClose' : p.kind === 'roof' || p.kind === 'line' ? 'splitIn' : 'strings');

// ---------- Drawing ----------

const r4 = (x: number) => Math.round(x * 10000) / 10000;

const fx = (effect: EffectId, s: Partial<EffectSettings> = {}): EffectSettings => ({ ...defaultSettings(effect), ...s });
/** An effect in colors of its own. */
const tint = (effect: EffectId, colors: string[], s: Partial<EffectSettings> = {}) => fx(effect, { palette: 'custom', colors, ...s });
const solid = (color: string, brightness: number) => tint('solid', [color], { brightness });

class Layer {
  clips: SeqClip[] = [];
  readonly name: string;
  readonly blend: BlendMode;

  constructor(name: string, blend: BlendMode) {
    this.name = name.slice(0, 60);
    this.blend = blend;
  }

  /** A clip from `t` for `dur` seconds. */
  add(targets: string[], t: number, dur: number, effect: EffectSettings, more: Partial<SeqClip> = {}): SeqClip | null {
    const start = r4(t);
    const duration = r4(t + dur) - start;
    if (duration < 0.05) return null;
    const clip: SeqClip = { id: newId('clip'), start, duration, targets, effect, ...more };
    if (clip.fadeIn != null) clip.fadeIn = r4(Math.min(clip.fadeIn, duration));
    if (clip.fadeOut != null) clip.fadeOut = r4(Math.min(clip.fadeOut, duration));
    this.clips.push(clip);
    return clip;
  }

  /**
   * A soft band of light that crosses the whole yard the way `way` goes, in `dur` seconds: it
   * wipes in from one side and out after it, so the yard behind it goes back to what it was.
   */
  band(t: number, dur: number, color: string, brightness: number, way: TransitionChoice, name: string) {
    const edge = Math.floor(dur * 0.7 * 10000) / 10000;
    this.add([YARD], t, dur, solid(color, brightness), { fadeIn: edge, transitionIn: way, fadeOut: edge, transitionOut: way, name });
  }

  track(): SeqTrack {
    return { id: newId('layer'), name: this.name, clips: this.clips, opacity: 1, blend: this.blend };
  }
}

/** The yard's 3-D pictures, one after another, each crossing into the next with `way` over `cross` seconds. */
class Sky extends Layer {
  private last: SeqClip | null = null;

  /** A picture from `t` to `end` (on the whole yard, or `targets`): it comes in over the one before it (or fades in from dark). */
  picture(t: number, end: number, effect: EffectSettings, name: string, way: TransitionChoice, fadeIn = 0, targets = [YARD]) {
    const clip = this.add(targets, t, end - t, effect, { name, transitionIn: way, ...(fadeIn ? { fadeIn } : {}) });
    if (clip) this.last = clip;
  }

  /** When the last picture ends. */
  endsAt() {
    return this.last ? this.last.start + this.last.duration : 0;
  }

  /** The last picture fades out over its last `seconds`, the way `way` goes. */
  fadeOut(seconds: number, way: TransitionChoice) {
    if (this.last) Object.assign(this.last, { fadeOut: r4(seconds), transitionOut: way });
  }
}

// ---------- Colors ----------

/** Jewels for the objects: far apart, each rich on its own. */
const JEWELS = ['#ff2d6f', '#ffb000', '#00d68f', '#2f6bff', '#b03cff', '#00c8e0', '#ff5a2a', '#7ae03a'];
const WARM = '#ffb35c';
const CANDLE = '#ffc27a';
const XMAS = ['#ff1a2e', '#00b84a', '#ffb428'];

/**
 * The serenade for a layout: a sequence of three and a half minutes that loops (dark at its start and its end).
 * The same layout always gets the same show, but for the clips' ids.
 */
export function serenade(layout: Layout, name = 'Serenade'): Sequence {
  const cast = castOf(layout);
  const dust = new Layer('Stardust on the wind', 'lighten');
  const air = new Layer('In the air (3-D)', 'lighten');
  const bands = new Layer('Bands of light through the yard', 'normal');
  const walk = new Layer('A color walks along the house', 'normal');
  const sky = new Sky('Yard 3-D', 'normal');
  // One lane per object: the roof and lines on top, then the ground, left to right.
  const lanes = new Map<string, Layer>();
  for (const p of [...cast.lines, ...cast.all.filter((q) => !cast.lines.includes(q))].slice(0, MAX_LANES)) lanes.set(p.key, new Layer(p.name, 'normal'));
  /** An object's lane (none for objects past the most layers a sequence may have: they play the yard's pictures). */
  const lane = (p: Piece) => lanes.get(p.key);
  const dir = (direction: Direction) => ({ direction });
  /** A spell, now and then: wisps of white stardust blow through the yard for a moment, and are gone. */
  const stardust = (t: number, dur: number, direction: Direction, speed: number, name: string) =>
    dust.add([YARD], t, dur, tint('stardust', ['#ffffff', '#fff1d0', '#d8ecff'], { brightness: 1, intensity: 0.45, size: 0.5, speed, direction }), { name, fadeIn: 1.2, fadeOut: 2 });

  // ----- First light (0–18): the yard wakes from dark, one object at a time, from the ground up. -----
  {
    const low = cast.all.filter((p) => p.kind !== 'tree' && !cast.lines.includes(p));
    const lowStep = stepOf(low.length, 0.5, 4);
    const treeStep = stepOf(cast.trees.length, 0.8, 3);
    // Each one leaves in turn from left to right at the end, into the starry sky behind.
    const leave = (p: Piece) => 14.5 + p.x * 3;
    low.forEach((p, i) => {
      const t = 1 + i * lowStep;
      const look = p.kind === 'bush' ? solid(WARM, 0.75) : tint('gradient', ['#ff7a59', '#ffc27a'], { brightness: 0.75 });
      lane(p)?.add([p.key], t, leave(p) - t, look, { name: 'First light', fadeIn: 2.5, transitionIn: rise(p), fadeOut: 2.5, transitionOut: 'dissolve', eachObject: true });
    });
    cast.trees.forEach((p, i) => {
      const t = 3 + i * treeStep;
      lane(p)?.add([p.key], t, leave(p) - t, tint('gradient', ['#0b6b34', '#27c463', '#ffd36b'], { brightness: 0.8 }), {
        name: 'First light: green to gold, up the tree',
        fadeIn: 3,
        transitionIn: 'wipeUp',
        fadeOut: 2.5,
        transitionOut: 'wipeDown',
        eachObject: true
      });
    });
    // The house opens from its middle, and its lights twinkle like candles.
    for (const p of cast.lines) {
      lane(p)?.add([p.key], 5.5, leave(p) - 5.5, tint('starlight', ['#ff9a40', '#ffc078', '#ffe0b0'], { brightness: 0.75, intensity: 0.65, speed: 0.4 }), {
        name: 'First light: candles',
        fadeIn: 4,
        transitionIn: 'splitOut',
        fadeOut: 2.5,
        transitionOut: 'splitIn'
      });
    }
    // The starry sky waits behind them, and shows as they go.
    sky.picture(11, 27, tint('starlight', ['#1a3cff', '#5a7dff', '#c8d8ff'], { brightness: 0.5, intensity: 0.7, speed: 0.35 }), 'Starry sky', 'fade', 3);
  }

  // ----- Jewels (18–38): each object takes a jewel color of its own, then passes it on to the right. -----
  // The night behind them turns violet, and a first wisp of stardust rises from the bushes to the roof.
  {
    sky.picture(24, chapter('Drifting light') + 3, tint('starlight', ['#2a0a6a', '#7a3cff', '#e6d0ff'], { brightness: 0.5, intensity: 0.7, speed: 0.35 }), 'Violet night', 'wipeUp');
    stardust(31, 8, 'right', 0.5, 'Stardust, from the bushes to the roof');
    const order = outsideIn(cast.all);
    const step = stepOf(order.length, 1, 7);
    const colorOf = new Map(order.map((p, i) => [p.key, JEWELS[i % JEWELS.length]]));
    const breathe = (color: string) => tint('breathe', [color], { brightness: 0.85, intensity: 0.3, speed: 0.3 });
    order.forEach((p, i) => {
      const l = lane(p);
      if (!l) return;
      const t = 18.5 + i * step;
      // The colors move one object to the right, a wave of them across the yard.
      const pass = 28 + p.x * 4;
      const fromLeft = cast.all[(cast.all.indexOf(p) - 1 + cast.all.length) % cast.all.length];
      l.add([p.key], t, pass + 2 - t, breathe(colorOf.get(p.key)!), { name: 'A jewel of its own', fadeIn: 2, transitionIn: rise(p) });
      const end = 35 + p.x * 2.5;
      l.add([p.key], pass, end - pass, breathe(colorOf.get(fromLeft.key)!), { name: 'Its neighbour’s jewel', transitionIn: 'wipeRight', fadeOut: 2, transitionOut: 'wipeRight', eachObject: true });
    });
  }

  // ----- Drifting light (38–65): one part of the yard glows at a time, and the light moves on: -----
  // to the left, across to the right, up to the roof, out to the street, back to the house, down
  // to the ground. The rest of the yard waits in the dark. Each part is a cloud of its own colors.
  {
    const T = chapter('Drifting light');
    const xs = cast.parts.map((p) => p.x);
    const ys = cast.parts.map((p) => p.y);
    const zs = cast.parts.map((p) => p.z);
    const mid = (v: number[]) => (Math.min(...v) + Math.max(...v)) / 2;
    const [mx, my, mz] = [mid(xs), mid(ys), mid(zs)];
    const deep = Math.max(...zs) - Math.min(...zs) > 0.05;
    const areas: { name: string; pick: (p: Piece) => boolean; way: TransitionChoice; colors: string[]; drift: Direction }[] = [
      { name: 'The left of the yard', pick: (p) => p.x < mx, way: 'wipeLeft', colors: ['#3a0a5a', '#ff2d6f', '#ffb000'], drift: 'left' },
      { name: 'The right of the yard', pick: (p) => p.x >= mx, way: 'wipeRight', colors: ['#00204a', '#00c8e0', '#7ae03a'], drift: 'right' },
      { name: 'Up on the house', pick: (p) => p.y >= my, way: 'wipeUp', colors: ['#1a0050', '#b03cff', '#5ad1ff'], drift: 'up' },
      ...(deep
        ? [
            { name: 'Out by the street', pick: (p: Piece) => p.z >= mz, way: 'wipeToward' as const, colors: ['#3a1000', '#ff5a2a', '#ffd23a'], drift: 'toward' as const },
            { name: 'Back by the house', pick: (p: Piece) => p.z < mz, way: 'wipeAway' as const, colors: ['#001a40', '#2f6bff', '#b8fbff'], drift: 'away' as const }
          ]
        : []),
      { name: 'Down on the ground', pick: (p) => p.y < my, way: 'wipeDown', colors: ['#003020', '#00d68f', '#c6ff3a'], drift: 'down' }
    ];
    // Each part glows on its own for a moment, then the light spreads to the next part (the
    // way the next one lies) and leaves the first behind, so it never goes dark between them.
    const list = areas.map((a) => ({ ...a, targets: cast.parts.filter(a.pick).map((p) => p.key) })).filter((a, k, all) => a.targets.length && (k === 0 || a.targets.join() !== all[k - 1].targets.join()));
    const cloud = (a: (typeof list)[number]) => fx('nebula', { palette: 'custom', colors: a.colors, brightness: 0.9, speed: 0.4, size: 0.6, intensity: 0.55, direction: a.drift });
    const hold = 0.6;
    const spread = 2;
    let t = T;
    list.forEach((a, k) => {
      const own = t + (k === 0 ? 3 : spread);
      const leave = own + hold;
      const next = list[k + 1];
      // The last one opens out to the whole yard: the tide comes in over it.
      sky.picture(t, leave + (next ? spread : 4), cloud(a), a.name, a.way, 0, a.targets);
      if (!next) return;
      sky.picture(leave, leave + 2 * spread, cloud(next), `${a.name}, on to ${next.name.toLowerCase()}`, next.way, 0, [...new Set([...a.targets, ...next.targets])]);
      t = leave + spread;
    });
  }

  // ----- Tide (65–87): color rolls across the yard, then toward the street; bands cross it every way. -----
  {
    const T = chapter('Tide');
    const ocean = ['#00186a', '#0060d0', '#00c8d0', '#6a3cff'];
    sky.picture(Math.min(T, sky.endsAt() - 4), T + 14, tint('wash', ocean, { brightness: 0.7, speed: 0.3, size: 0.8, intensity: 0.3, ...dir('right') }), 'Tide, across the yard', 'iris');
    sky.picture(T + 10, T + 24, tint('wash', ['#003a8a', '#00b0c8', '#7a4cff', '#00e0a8'], { brightness: 0.7, speed: 0.3, size: 0.7, intensity: 0.35, ...dir('toward') }), 'Tide, toward the street', 'wipeToward');
    // A color walks along the roof, segment by segment, to the right, and runs back quickly.
    const keys = cast.keys;
    const step = stepOf(keys.length, 0.9, 6.5);
    const quick = step * 0.4;
    const colors = ['#00c8d0', '#2f7bff', '#8a5cff', '#00e0a0'];
    const path = keys.length > 1 ? [...keys, ...[...keys].reverse().slice(1)] : keys;
    // Each step waits for the one before it; each clip reaches into the next (to cross over) but no further.
    const gap = (i: number) => (i < keys.length - 1 ? step : quick);
    let at = T + 2;
    path.forEach((p, i) => {
      const last = i === path.length - 1;
      const goingRight = i < keys.length;
      const t = at;
      at += gap(i);
      walk.add([p.key], t, last ? 2 : gap(i) + 0.95 * gap(i + 1), solid(colors[i % colors.length], 0.85), {
        name: goingRight ? 'Walks right' : 'Runs back',
        ...(i === 0 ? { fadeIn: 1 } : {}),
        transitionIn: goingRight ? 'wipeRight' : 'wipeLeft',
        ...(last ? { fadeOut: 1.5 } : {})
      });
    });
    bands.band(T + 3.5, 4.5, '#b8fbff', 0.7, 'wipeRight', 'Band, left to right');
    bands.band(T + 8.2, 4.3, '#d6c2ff', 0.65, 'wipeLeft', 'Band, right to left');
    bands.band(T + 12.8, 4, '#e6fbff', 0.75, 'wipeToward', 'Band, from the house to the street');
    bands.band(T + 17, 4, '#9fe8ff', 0.7, 'wipeAway', 'Band, from the street to the house');
    bands.band(T + 21.2, 4, '#c9b8ff', 0.7, 'wipeToward', 'Band, from the house to the street');
  }

  // ----- Aurora (87–107): everything moves up and down: a nebula rises, curtains hang from the roof, helixes twist up the trees. -----
  {
    const T = chapter('Aurora');
    const aurora = ['#00ff8a', '#00d4ff', '#7a4cff', '#ff4fd8'];
    sky.picture(T - 2, T + 22, fx('nebula', { palette: 'aurora', brightness: 0.65, speed: 0.35, size: 0.7, ...dir('up') }), 'Nebula, rising', 'wipeUp');
    for (const p of cast.lines) {
      lane(p)?.add([p.key], T + 1, 17, tint('aurora', aurora, { brightness: 0.85, speed: 0.35, intensity: 0.5 }), { name: 'Northern lights', fadeIn: 3, transitionIn: 'wipeDown', fadeOut: 3, transitionOut: 'wipeUp' });
    }
    const step = stepOf(cast.trees.length, 1.2, 4);
    cast.trees.forEach((p, i) => {
      lane(p)?.add([p.key], T + 5 + i * step, 12.5 - i * step * 0.5, tint('helix', ['#3dffb0', '#b46bff', '#5ad1ff'], { brightness: 0.9, speed: 0.35 }), {
        name: 'Helix, up the tree',
        fadeIn: 2.5,
        transitionIn: 'wipeUp',
        fadeOut: 2.5,
        transitionOut: 'wipeDown'
      });
    });
    bands.band(T + 3.5, 4, '#a6ffd8', 0.65, 'wipeUp', 'Curtain of light, rising');
    bands.band(T + 8, 4, '#d2b6ff', 0.65, 'wipeUp', 'Curtain of light, rising');
    bands.band(T + 12.5, 4.5, '#bff3ff', 0.6, 'wipeDown', 'Curtain of light, falling');
  }

  // ----- Canvases (107–129): the yard is one canvas of color, and the mood turns with it: blush, -----
  // coral, amber, then plum as dusk comes. At the end a breeze of light crosses it, quickly, and back.
  {
    const T = chapter('Canvases');
    const canvas = (colors: string[], direction: Direction) => tint('wash', colors, { brightness: 0.75, speed: 0.2, size: 1, intensity: 0.1, direction });
    sky.picture(T - 1, T + 6.5, canvas(['#ff3f74', '#ff8fa3', '#ffb3a0'], 'up'), 'Canvas: blush', 'diagonal');
    sky.picture(T + 4.5, T + 11, canvas(['#ff4a1a', '#ff7a45', '#ff9f6a'], 'right'), 'Canvas: coral', 'wipeToward');
    sky.picture(T + 9, T + 16, canvas(['#ff9a1a', '#ffc04a', '#ffdf8a'], 'up'), 'Canvas: amber', 'wipeUp');
    sky.picture(T + 14, T + 24, canvas(['#3a0a5a', '#7a1f6a', '#b8407a'], 'left'), 'Canvas: plum dusk', 'iris');
    bands.band(T + 16.5, 2, '#fff2c8', 0.8, 'wipeRight', 'A quick breeze, left to right');
    bands.band(T + 18.6, 2, '#ffd0e4', 0.75, 'wipeLeft', 'A quick breeze, back');
  }

  // ----- Snowfall (129–151): dusk comes down from the top, snow drifts through everything, the trees swirl. -----
  {
    const T = chapter('Snowfall');
    sky.picture(T - 2, T + 24, tint('wash', ['#06123a', '#0c2a7a', '#1a4cb0', '#0a1a50'], { brightness: 0.55, speed: 0.25, size: 0.8, intensity: 0.2, ...dir('down') }), 'Winter dusk', 'wipeDown');
    air.add([YARD], T + 0.5, 21, fx('snowfall', { brightness: 0.95, intensity: 0.5, speed: 0.4 }), { name: 'Snowfall', fadeIn: 3, fadeOut: 3 });
    const step = stepOf(cast.trees.length, 1.5, 5);
    cast.trees.forEach((p, i) => {
      lane(p)?.add([p.key], T + 4 + i * step, 14 - i * step, tint('vortex', ['#ffffff', '#7fd4ff', '#2a5cff'], { brightness: 0.8, speed: 0.25, intensity: 0.4 }), {
        name: 'Snow swirling round the tree',
        fadeIn: 2.5,
        transitionIn: 'wipeUp',
        fadeOut: 2.5,
        transitionOut: 'dissolve'
      });
    });
    for (const p of cast.lines) {
      lane(p)?.add([p.key], T + 3, 16.5, tint('starlight', ['#ffffff', '#a8d4ff', '#5a8cff'], { brightness: 0.75, intensity: 0.6, speed: 0.35 }), {
        name: 'Icicles',
        fadeIn: 3,
        transitionIn: 'splitOut',
        fadeOut: 2.5,
        transitionOut: 'splitIn'
      });
    }
    const low = [...cast.bushes, ...cast.shapes].sort((a, b) => a.x - b.x);
    const lowStep = stepOf(low.length, 0.7, 4);
    low.forEach((p, i) => {
      lane(p)?.add([p.key], T + 8 + i * lowStep, 11 - i * lowStep, tint('breathe', ['#cfe8ff'], { brightness: 0.55, intensity: 0.4, speed: 0.25 }), {
        name: 'Frost',
        fadeIn: 2,
        transitionIn: rise(p),
        fadeOut: 2
      });
    });
  }

  // ----- Fireflies (151–171): a lantern is carried from the house out to the street and back, among -----
  // fireflies, while the summer night deepens to midnight blue. A brisk gust of stardust ends it.
  {
    const T = chapter('Fireflies');
    sky.picture(T - 2, T + 12, tint('wash', ['#002a24', '#003c4f', '#10204a', '#062e1c'], { brightness: 0.6, speed: 0.25, size: 0.8, intensity: 0.15, ...dir('away') }), 'Summer night', 'wipeAway');
    sky.picture(T + 9, T + 22, tint('wash', ['#0a0a3a', '#1a1060', '#2a0a4a', '#06204a'], { brightness: 0.6, speed: 0.25, size: 0.8, intensity: 0.15, ...dir('right') }), 'Midnight blue', 'wipeToward');
    stardust(T + 17, 7, 'left', 0.75, 'Stardust, a brisk gust');
    air.add([YARD], T + 0.5, 19, tint('fireflies', ['#ffd23a', '#c6ff3a', '#ffe9a0'], { brightness: 1, intensity: 0.55, size: 0.6, speed: 0.35 }), { name: 'Fireflies', fadeIn: 2, fadeOut: 2 });
    const order = backToFront(cast.all);
    const step = stepOf(order.length, 1.1, 6);
    const glow = 3.4;
    const back = T + 3 + (order.length - 1) * step + glow + 0.3;
    order.forEach((p, i) => {
      const l = lane(p);
      if (!l) return;
      const lantern = { fadeIn: 1.4, transitionIn: 'iris' as const, fadeOut: 1.8 };
      l.add([p.key], T + 3 + i * step, glow, solid(WARM, 0.9), { name: 'Lantern, out to the street', ...lantern });
      l.add([p.key], back + (order.length - 1 - i) * step, glow, solid('#ffd08a', 0.9), { name: 'Lantern, back to the house', ...lantern });
    });
  }

  // ----- Murmuration (171–191): a flock of starlings turns over the yard against a glowing sunset. -----
  {
    const T = chapter('Murmuration');
    sky.picture(T - 2, T + 22, fx('murmuration', { palette: 'sunset', brightness: 0.9, speed: 0.4, intensity: 0.6 }), 'Starlings at sunset', 'diagonal');
    bands.band(T + 12, 4, '#ffd9a8', 0.55, 'splitOut', 'Band, out from the middle');
    bands.band(T + 16.2, 4, '#ffb0c8', 0.55, 'splitIn', 'Band, in from the sides');
  }

  // ----- Christmas (191–215): rings of red, green and gold roll out over the bushes; the trees -----
  // twinkle and the house wears candy canes; then a golden wave turns everything warm.
  {
    const T = chapter('Christmas');
    sky.picture(T - 2, T + 20, tint('wash', XMAS, { brightness: 0.75, speed: 0.3, size: 0.6, intensity: 0.6, ...dir('out') }), 'Rings of red, green and gold', 'iris');
    sky.picture(T + 16, T + 36, solid(CANDLE, 0.4), 'Warm glow', 'fade');
    sky.fadeOut(4, 'wipeDown');
    // Candlelight twinkles over the warm glow until goodnight.
    air.add([YARD], T + 13, 14, tint('starlight', ['#fff0d8', '#ffd9a0'], { brightness: 1, intensity: 0.55, speed: 0.3 }), { name: 'Candlelight', fadeIn: 3, fadeOut: 4 });
    const order = outsideIn(cast.all);
    const step = stepOf(order.length, 0.8, 6);
    const lookOf = (p: Piece): [EffectSettings, string] | null =>
      p.kind === 'tree'
        ? [tint('twinkle', [...XMAS, '#fff0d0'], { brightness: 0.85, intensity: 0.6, speed: 0.35 }), 'Twinkling']
        : p.kind === 'roof' || p.kind === 'line'
          ? [fx('candy', { brightness: 0.8, speed: 0.25, intensity: 0.4 }), 'Candy cane']
          : p.kind === 'bush'
            ? null
            : [tint('starlight', ['#ff9a40', '#ffc078', '#ffe0b0'], { brightness: 0.8, intensity: 0.6, speed: 0.4 }), 'Candlelight'];
    // ----- Goodnight (215–229): front to back, each object goes out the way it came: the street first, -----
    // the house last; a last wisp of stardust drifts away over them.
    stardust(chapter('Goodnight') + 3, 9, 'right', 0.45, 'Stardust, the last of the magic');
    const front = backToFront(cast.all).reverse();
    const nightStep = stepOf(front.length, 0.9, 6);
    order.forEach((p, i) => {
      const l = lane(p);
      if (!l) return;
      // A golden wave across the yard: every object turns warm, left to right.
      const warm = T + 12.5 + p.x * 3;
      const look = lookOf(p);
      if (look) l.add([p.key], T + 4 + i * step, warm + 2.5 - (T + 4 + i * step), look[0], { name: look[1], fadeIn: 2, transitionIn: rise(p) });
      const k = front.indexOf(p);
      const end = chapter('Goodnight') + 2 + k * nightStep + (cast.lines.includes(p) ? 1 : 0);
      l.add([p.key], warm, end - warm, solid(CANDLE, 0.7), {
        name: 'Warm, then goodnight',
        transitionIn: rise(p),
        ...(look ? {} : { fadeIn: 2.5 }),
        fadeOut: 3.5,
        transitionOut: fall(p),
        eachObject: true
      });
    });
  }

  const tracks = [dust, air, bands, walk, ...lanes.values(), sky].filter((l) => l.clips.length).map((l) => l.track());
  return {
    id: '',
    name,
    duration: SERENADE_SECONDS,
    loop: true,
    tracks,
    audio: [{ id: newId('audio'), name: 'Audio 1', clips: [], volume: 1 }],
    markers: SERENADE_CHAPTERS.map((c) => ({ id: newId('marker'), t: c.t, label: c.label }))
  };
}
