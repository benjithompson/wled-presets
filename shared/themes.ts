// Color themes: a visitor plays a scene in colors of their choice, as WLED plays an effect with
// a palette. A theme is one of the effects' palettes: every effect the scene draws takes it in
// place of its own. A scene's WLED presets and its sequence keep their colors.

import { fromHex } from './color.ts';
import { paletteInfo, type EffectSettings, type PaletteId } from './effects.ts';
import type { Scene } from './types.ts';

export interface ColorTheme {
  id: PaletteId;
  name: string;
  /** Its colors, for swatches and the page's background (the palette's own, near-black left out). */
  colors: string[];
  /** Holidays are listed after the everyday themes. */
  holiday?: true;
}

/** A palette's colors as a swatch shows them: the near-black ones (the dark end of fire, ocean, galaxy) left out. */
const visible = (colors: string[]) => colors.filter((c) => {
  const [r, g, b] = fromHex(c);
  return 0.3 * r + 0.55 * g + 0.15 * b > 0.08;
});

const theme = (id: PaletteId, holiday?: true): ColorTheme => ({ id, name: paletteInfo(id).name, colors: visible(paletteInfo(id).colors), ...(holiday ? { holiday } : {}) });

/** The themes visitors pick from, in the order the page lists them. */
export const THEMES: ColorTheme[] = [
  theme('rainbow'),
  theme('party'),
  theme('neon'),
  theme('sunset'),
  theme('fire'),
  theme('ocean'),
  theme('ice'),
  theme('aurora'),
  theme('galaxy'),
  theme('forest'),
  theme('tropical'),
  theme('pastel'),
  theme('royal'),
  theme('warm'),
  theme('christmas', true),
  theme('candy', true),
  theme('halloween', true),
  theme('autumn', true),
  theme('patriotic', true),
  theme('valentine', true),
  theme('shamrock', true),
  theme('hanukkah', true)
];

const BY_ID = new Map(THEMES.map((t) => [t.id as string, t]));

/** The theme with this id, or null (not one visitors can pick). */
export const themeOf = (id: string | null | undefined): ColorTheme | null => (id ? (BY_ID.get(id) ?? null) : null);

/** A scene's effects in a theme's colors: every effect takes the theme's palette. */
export function themeEffects(effects: Record<string, EffectSettings>, theme: ColorTheme | null): Record<string, EffectSettings> {
  if (!theme) return effects;
  return Object.fromEntries(
    Object.entries(effects).map(([k, { colors: _, ...e }]) => [k, { ...e, palette: theme.id }])
  );
}

/** True when a theme changes how the scene looks: it draws effects of its own (not a sequence's). */
export const takesTheme = (scene: Pick<Scene, 'effects' | 'sequenceId'>) => !scene.sequenceId && Object.keys(scene.effects ?? {}).length > 0;

/** What the line and the activity log call a scene in a theme: "Aurora in Halloween". */
export const themedName = (name: string, theme: ColorTheme | null) => (theme ? `${name} in ${theme.name}` : name);
