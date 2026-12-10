import { describe, expect, it } from 'vitest';
import { FingerPicker, PALM_PX, STILL_PX } from '../../web/src/yard/paintFingers.ts';

describe('which touch paints on the locked paint screen', () => {
  it('lets the first finger paint, and ignores a second one while it draws', () => {
    const f = new FingerPicker();
    expect(f.down({ id: 1, x: 0, y: 0 })).toEqual({ paint: true });
    expect(f.move({ id: 1, x: STILL_PX + 1, y: 0 })).toBe(true);
    expect(f.down({ id: 2, x: 100, y: 0 })).toEqual({ paint: false });
    expect(f.move({ id: 2, x: 150, y: 0 })).toBe(false);
    expect(f.up(2)).toBe(false);
    expect(f.up(1)).toBe(true);
  });

  it('hands over from a touch that rested still (a thumb, a hand) to the next one', () => {
    const f = new FingerPicker();
    f.down({ id: 1, x: 0, y: 0 });
    f.move({ id: 1, x: 3, y: 2 });
    expect(f.down({ id: 2, x: 100, y: 0 })).toEqual({ paint: true, replaces: 1 });
    // The resting touch stays ignored, even when it moves later.
    expect(f.move({ id: 1, x: 80, y: 0 })).toBe(false);
    expect(f.ignored.has(1)).toBe(true);
    expect(f.move({ id: 2, x: 120, y: 0 })).toBe(true);
  });

  it('never paints with a touch the size of a palm', () => {
    const f = new FingerPicker();
    expect(f.down({ id: 1, x: 0, y: 0, width: PALM_PX + 10, height: 40 })).toEqual({ paint: false });
    expect(f.down({ id: 2, x: 50, y: 0, width: 1, height: 1 })).toEqual({ paint: true });
  });

  it('lets a new finger paint once the painting one lifts, while others still rest on the screen', () => {
    const f = new FingerPicker();
    f.down({ id: 1, x: 0, y: 0 });
    f.move({ id: 1, x: 40, y: 0 });
    f.down({ id: 2, x: 200, y: 0 });
    f.up(1);
    expect(f.down({ id: 3, x: 10, y: 10 })).toEqual({ paint: true });
    expect(f.move({ id: 2, x: 210, y: 0 })).toBe(false);
  });
});
