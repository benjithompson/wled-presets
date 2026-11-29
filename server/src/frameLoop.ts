/**
 * Calls `fn` a given number of times a second, on a steady beat. Node's setInterval waits a
 * whole number of milliseconds after each call starts, so 60 a second comes out near 58, and a
 * late call pushes all the later ones back. Here each call aims at its own deadline (the start
 * plus n periods), so the rate holds on average; after a stall of more than a frame it skips
 * ahead instead of running the missed frames back to back.
 */
/** How the clock kept its beat (see FrameLoop.health): frames, ones that came late, the latest, and the longest a frame took to draw. */
export interface LoopHealth {
  frames: number;
  /** Frames that came more than STALL_MS after their time: the lights paused that long. */
  stalls: number;
  /** The longest a frame came after its time, in ms. */
  lateMs: number;
  /** The longest a frame took to draw and send, in ms. */
  workMs: number;
}

/** A frame this late is a pause anyone can see. */
export const STALL_MS = 100;

export class FrameLoop {
  private timer: NodeJS.Timeout | null = null;
  private stats: LoopHealth = { frames: 0, stalls: 0, lateMs: 0, workMs: 0 };
  /** When the last frame started (0: none since start). */
  private lastStart = 0;
  private next = 0;
  private period: number;
  private fn: () => void;

  constructor(fn: () => void, hz: number) {
    this.fn = fn;
    this.period = 1000 / hz;
  }

  get running() {
    return this.timer !== null;
  }

  /** Changes the rate; a running loop keeps its beat from the next frame on. */
  setRate(hz: number) {
    this.period = 1000 / hz;
  }

  start() {
    if (this.timer) return;
    this.next = performance.now() + this.period;
    this.lastStart = 0;
    this.schedule();
  }

  stop() {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  private schedule() {
    this.timer = setTimeout(this.run, Math.max(0, this.next - performance.now()));
  }

  /** How it kept its beat since the last call (and starts counting again). */
  health(): LoopHealth {
    const h = this.stats;
    this.stats = { frames: 0, stalls: 0, lateMs: 0, workMs: 0 };
    return h;
  }

  private run = () => {
    const timer = this.timer;
    const start = performance.now();
    // Late: longer than a frame since the last one started (the server was busy, or paused).
    const late = this.lastStart ? start - this.lastStart - this.period : 0;
    this.lastStart = start;
    this.fn();
    const now = performance.now();
    const s = this.stats;
    s.frames++;
    if (late > STALL_MS) s.stalls++;
    s.lateMs = Math.max(s.lateMs, late);
    s.workMs = Math.max(s.workMs, now - start);
    // fn may have stopped (or restarted) the loop.
    if (this.timer !== timer) return;
    this.next += this.period;
    if (now - this.next > this.period) this.next = now + this.period;
    this.schedule();
  };
}

/**
 * For the log: the frames that came late in a stretch of `minutes`, or null when none did. A
 * late frame is the server pausing (busy, or its machine), which every device shows at once;
 * with none, a light that stutters gets its frames on time and loses them on the way (Wi-Fi).
 * `blockedMs`: the longest the server could do nothing else (Node's event loop), when known.
 */
export function stallText(h: LoopHealth, minutes: number, blockedMs?: number): string | null {
  if (!h.stalls) return null;
  const s = (ms: number) => `${(ms / 1000).toFixed(2)} s`;
  const blocked = blockedMs != null && blockedMs >= STALL_MS ? `, the server busy for up to ${s(blockedMs)} at a time` : '';
  return `The lights paused ${h.stalls} time${h.stalls === 1 ? '' : 's'} in the last ${minutes === 1 ? 'minute' : `${minutes} minutes`}: frames came up to ${s(h.lateMs)} late (drawing one took up to ${Math.round(h.workMs)} ms${blocked})`;
}
