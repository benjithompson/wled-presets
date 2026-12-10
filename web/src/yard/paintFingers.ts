// Which touch paints on Light Painter's locked screen. A small child holds the phone with a
// thumb on the glass, rests the side of a hand on it, or lands two fingers at once: only one
// touch paints, and the others do nothing (no zoom, no second line).
//
// - A touch as big as a palm (where the phone reports the size of a touch) never paints.
// - The first touch paints. A touch that lands while it paints is ignored if the painting finger
//   is drawing (it moved), and takes over if the painting finger has been still: that one is most
//   likely a thumb or a hand resting on the screen, and the new one the finger meant to paint.
// - A touch that was ignored stays ignored until it lifts; when the painting finger lifts, the
//   next touch to land paints, while the others still rest on the screen.

/** A touch wider or taller than this (CSS pixels) is a palm or the side of a hand. */
export const PALM_PX = 70;
/** A painting finger that moved less than this (CSS pixels) since it landed has been still. */
export const STILL_PX = 12;

export interface TouchPoint {
  id: number;
  x: number;
  y: number;
  /** The size of the contact, where the browser reports it (0 or 1 where it does not). */
  width?: number;
  height?: number;
}

export const isPalm = (t: Pick<TouchPoint, 'width' | 'height'>) => Math.max(t.width ?? 0, t.height ?? 0) > PALM_PX;

export class FingerPicker {
  /** The touch that paints, where it landed, and whether it has moved since. */
  painter: { id: number; x: number; y: number; moved: boolean } | null = null;
  readonly ignored = new Set<number>();

  /** A touch lands. `paint`: it paints from now on; `replaces`: the still touch it takes over from. */
  down(t: TouchPoint): { paint: boolean; replaces?: number } {
    if (isPalm(t) || this.painter?.moved) {
      this.ignored.add(t.id);
      return { paint: false };
    }
    const replaces = this.painter?.id;
    if (replaces != null) this.ignored.add(replaces);
    this.painter = { id: t.id, x: t.x, y: t.y, moved: false };
    return replaces != null ? { paint: true, replaces } : { paint: true };
  }

  /** A touch moves: true if it is the one that paints. */
  move(t: TouchPoint): boolean {
    const p = this.painter;
    if (!p || p.id !== t.id) return false;
    if (!p.moved && Math.hypot(t.x - p.x, t.y - p.y) >= STILL_PX) p.moved = true;
    return true;
  }

  /** A touch lifts: true if it was the one that painted. */
  up(id: number): boolean {
    this.ignored.delete(id);
    if (this.painter?.id !== id) return false;
    this.painter = null;
    return true;
  }

  reset() {
    this.painter = null;
    this.ignored.clear();
  }
}
