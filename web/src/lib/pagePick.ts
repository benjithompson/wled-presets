import type { PublicState } from '../../../shared/types.ts';

/**
 * A scene or a color this page just picked. Its card is lit and "Now playing" names it from the
 * tap on, whatever states arrive meanwhile: one the server sent before it took the pick (the
 * events can come late through a proxy, or while the lights take seconds to answer) would
 * otherwise put the old one back, and the tap would look like it failed.
 */
export interface PagePick {
  /** Tells one pick from the next, so a late answer to an earlier one does not change it. */
  id: number;
  /** What it changes: the scene (and its theme) or the color. */
  patch: Pick<PublicState, 'currentSceneId' | 'currentColor' | 'currentTheme' | 'playlistSceneId'>;
  /** When it became the current one on the server (its answer), or null while on its way. */
  since: number | null;
}

let next = 0;

export function scenePick(sceneId: string, theme: string | null): PagePick {
  return { id: ++next, since: null, patch: { currentSceneId: sceneId, currentColor: null, currentTheme: theme, playlistSceneId: null } };
}

export function colorPick(hex: string): PagePick {
  return { id: ++next, since: null, patch: { currentSceneId: null, currentColor: hex, currentTheme: null, playlistSceneId: null } };
}

/** The server's state has the pick, or something newer than it: the pick is no longer needed. */
export function caughtUp(state: PublicState, pick: PagePick): boolean {
  return pick.since != null && state.currentSince >= pick.since;
}

/** The state as the page shows it: the server's, with this page's pick over it until the server has caught up. */
export function withPick<S extends PublicState | undefined>(state: S, pick: PagePick | null): S {
  if (!state || !pick || caughtUp(state, pick)) return state;
  return { ...state, ...pick.patch };
}
