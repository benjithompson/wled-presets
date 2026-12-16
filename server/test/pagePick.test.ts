import { describe, expect, it } from 'vitest';
import type { PublicState } from '../../shared/types.ts';
import { caughtUp, colorPick, scenePick, withPick } from '../../web/src/lib/pagePick.ts';

const state = (o: Partial<PublicState> = {}) => ({ currentSceneId: 'old', currentColor: null, currentTheme: null, playlistSceneId: 'step', currentSince: 100, scenes: [] }) as unknown as PublicState & typeof o;

describe('a pick shown at once on the public page', () => {
  it('shows the picked scene over the state, whatever arrives while it is on its way', () => {
    const p = scenePick('new', 'rainbow');
    // An older state, sent before the server took the pick, still shows the pick.
    expect(withPick(state(), p)).toMatchObject({ currentSceneId: 'new', currentTheme: 'rainbow', currentColor: null, playlistSceneId: null });
    expect(withPick(state({ currentSince: 999 } as never), p).currentSceneId).toBe('new');
  });

  it('keeps showing it until a state as new as the pick arrives', () => {
    const p = { ...scenePick('new', null), since: 200 };
    expect(caughtUp({ ...state(), currentSince: 150 }, p)).toBe(false);
    expect(withPick({ ...state(), currentSince: 150 }, p).currentSceneId).toBe('new');
    // The server has it, or something newer (someone else's pick): the server's state wins.
    expect(caughtUp({ ...state(), currentSince: 200 }, p)).toBe(true);
    expect(withPick({ ...state(), currentSince: 250, currentSceneId: 'theirs' }, p).currentSceneId).toBe('theirs');
  });

  it('shows a picked color in place of the scene', () => {
    expect(withPick(state(), colorPick('#ff8800'))).toMatchObject({ currentSceneId: null, currentColor: '#ff8800', currentTheme: null });
  });

  it('leaves the state alone with no pick, and before there is one', () => {
    const s = state();
    expect(withPick(s, null)).toBe(s);
    expect(withPick(undefined, scenePick('new', null))).toBeUndefined();
  });

  it('tells picks apart', () => {
    expect(scenePick('a', null).id).not.toBe(scenePick('a', null).id);
  });
});
