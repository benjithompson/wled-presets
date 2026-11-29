import { describe, expect, it } from 'vitest';
import { FrameLoop, stallText } from '../src/frameLoop.ts';

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe('the frame clock', () => {
  it('counts the frames that came late: a pause anyone can see', async () => {
    let n = 0;
    const loop = new FrameLoop(() => {
      // The fifth frame keeps the server busy for 250 ms: the next one comes that late.
      if (++n === 5) {
        const end = performance.now() + 250;
        while (performance.now() < end);
      }
    }, 30);
    loop.start();
    await wait(800);
    loop.stop();
    const h = loop.health();
    expect(h.frames).toBeGreaterThan(10);
    expect(h.stalls).toBe(1);
    expect(h.lateMs).toBeGreaterThan(150);
    expect(h.workMs).toBeGreaterThanOrEqual(249);
    // Counted again from nothing.
    expect(loop.health()).toEqual({ frames: 0, stalls: 0, lateMs: 0, workMs: 0 });
  });

  it('says so in the log only when frames came late', () => {
    expect(stallText({ frames: 1800, stalls: 0, lateMs: 40, workMs: 3 }, 1, 30)).toBeNull();
    expect(stallText({ frames: 1790, stalls: 3, lateMs: 420, workMs: 6.4 }, 1, 410)).toBe(
      'The lights paused 3 times in the last minute: frames came up to 0.42 s late (drawing one took up to 6 ms, the server busy for up to 0.41 s at a time)'
    );
    expect(stallText({ frames: 1799, stalls: 1, lateMs: 130, workMs: 2 }, 1, 20)).toBe('The lights paused 1 time in the last minute: frames came up to 0.13 s late (drawing one took up to 2 ms)');
  });
});
