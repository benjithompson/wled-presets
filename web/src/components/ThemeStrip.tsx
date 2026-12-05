import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { ChevronLeft, ChevronRight, Undo2 } from 'lucide-react';
import { THEMES, type ColorTheme } from '../../../shared/themes.ts';
import { cn } from '../lib/utils.ts';

/** A theme's swatch: its colors around a small disc, as a palette wheel. */
export const swatchOf = (colors: string[]) => (colors.length > 1 ? `conic-gradient(from 200deg, ${[...colors, colors[0]].join(', ')})` : (colors[0] ?? 'transparent'));

/**
 * The color themes a scene can play in, as one row of chips (the scene's own colors first, the
 * holidays last) that scrolls sideways: swiped on a phone, with arrows on a wider screen. The
 * picked one is kept in view.
 */
export function ThemeStrip({ value, disabled, onPick }: { value: string | null; disabled?: boolean; onPick: (theme: ColorTheme | null) => void }) {
  const scroller = useRef<HTMLDivElement>(null);
  const [edges, setEdges] = useState({ left: false, right: false });

  const measure = () => {
    const el = scroller.current;
    if (!el) return;
    const left = el.scrollLeft > 2;
    const right = el.scrollLeft + el.clientWidth < el.scrollWidth - 2;
    setEdges((e) => (e.left === left && e.right === right ? e : { left, right }));
  };

  useEffect(() => {
    const el = scroller.current;
    if (!el) return;
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // The picked chip in view (sideways only: the page itself does not move).
  useLayoutEffect(() => {
    const el = scroller.current;
    const chip = el?.querySelector<HTMLElement>('[aria-pressed="true"]');
    if (!el || !chip) return;
    // The scroller is the chip's offset parent: its offsetLeft is from the start of the row.
    const start = chip.offsetLeft;
    if (start < el.scrollLeft || start + chip.offsetWidth > el.scrollLeft + el.clientWidth) el.scrollLeft = start - (el.clientWidth - chip.offsetWidth) / 2;
  }, [value]);

  const page = (dir: 1 | -1) => scroller.current?.scrollBy({ left: dir * scroller.current.clientWidth * 0.8, behavior: 'smooth' });

  const everyday = THEMES.filter((t) => !t.holiday);
  const holidays = THEMES.filter((t) => t.holiday);
  const chip = (on: boolean) =>
    cn(
      'inline-flex shrink-0 snap-start items-center gap-1.5 rounded-full py-1 pr-3 pl-1 text-xs font-medium whitespace-nowrap ring-1 backdrop-blur-md transition disabled:cursor-not-allowed disabled:opacity-60 sm:text-sm',
      on
        ? 'bg-stone-900 text-white ring-stone-900 dark:bg-white dark:text-stone-950 dark:ring-white'
        : 'bg-white/65 text-stone-700 ring-stone-900/10 hover:bg-white/90 dark:bg-stone-900/45 dark:text-stone-300 dark:ring-white/10 dark:hover:bg-stone-900/70'
    );

  return (
    <div className="relative min-w-0">
      <div
        ref={scroller}
        role="group"
        aria-label="Color theme"
        onScroll={measure}
        className="relative flex snap-x gap-1.5 overflow-x-auto py-1 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden"
        style={{
          maskImage: `linear-gradient(90deg, ${edges.left ? 'transparent, #000 2.5rem' : '#000'}, ${edges.right ? '#000 calc(100% - 2.5rem), transparent' : '#000'})`
        }}
      >
        <button type="button" aria-pressed={value == null} disabled={disabled} onClick={() => onPick(null)} className={chip(value == null)} title="Each scene in the colors it was made with">
          <span className="grid size-5 place-items-center rounded-full ring-1 ring-current/20">
            <Undo2 className="size-3" aria-hidden />
          </span>
          Original
        </button>
        {[everyday, holidays].map((group, i) => (
          <div key={i} className="contents">
            {i ? <span aria-hidden className="mx-1 w-px shrink-0 self-stretch bg-stone-900/15 dark:bg-white/15" /> : null}
            {group.map((t) => {
              const on = value === t.id;
              return (
                <button key={t.id} type="button" aria-pressed={on} disabled={disabled} onClick={() => onPick(t)} className={chip(on)}>
                  <span className="size-5 shrink-0 rounded-full ring-1 ring-stone-900/15 dark:ring-white/20" style={{ background: swatchOf(t.colors) }} aria-hidden />
                  {t.name}
                </button>
              );
            })}
          </div>
        ))}
      </div>
      {/* Arrows for a mouse; a phone swipes. */}
      {(['left', 'right'] as const).map((side) =>
        edges[side] ? (
          <button
            key={side}
            type="button"
            tabIndex={-1}
            aria-hidden
            onClick={() => page(side === 'left' ? -1 : 1)}
            className={cn(
              'absolute top-1/2 hidden size-7 -translate-y-1/2 place-items-center rounded-full bg-white/90 text-stone-700 shadow ring-1 ring-stone-900/10 hover:bg-white sm:grid dark:bg-stone-800/90 dark:text-stone-200 dark:ring-white/10',
              side === 'left' ? 'left-0' : 'right-0'
            )}
          >
            {side === 'left' ? <ChevronLeft className="size-4" /> : <ChevronRight className="size-4" />}
          </button>
        ) : null
      )}
    </div>
  );
}
