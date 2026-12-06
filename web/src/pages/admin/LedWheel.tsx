// A jog wheel for picking an LED: a strip of ticks, one per LED, that turns as you drag it
// sideways and spins on after a flick, like a wheel. A tap does nothing (it only stops a spin),
// so a finger that lands on it while scrolling the panel never makes the LED jump; an up and
// down drag scrolls the panel as usual.

import { useEffect, useRef, useState } from 'react';
import { cn } from '../../lib/utils.ts';

/** How far a finger moves before the wheel turns, in pixels: less is a tap or a scroll. */
const SLOP = 10;
/** Fastest spin after a flick, in pixels a millisecond. */
const MAX_SPEED = 4;
/** How much of its speed a spin keeps after each millisecond. */
const FRICTION = 0.996;

/** Where the wheel is, `pos` LEDs along, after a drag of `dx` pixels from `from` (the ticks follow the finger), held to 0..n-1. */
export function wheelPos(from: number, dx: number, spacing: number, n: number): number {
  return Math.max(0, Math.min(n - 1, from - dx / spacing));
}

export function LedWheel({
  value,
  count,
  onChange,
  label = (i) => String(i),
  marked,
  spacing = 16,
  className
}: {
  /** The LED picked, 0..count-1. */
  value: number;
  count: number;
  onChange: (led: number) => void;
  /** The number to show under every tenth tick. */
  label?: (i: number) => string;
  /** LEDs with a dot (marked). */
  marked?: ReadonlySet<number>;
  /** Pixels a tick: more is slower. */
  spacing?: number;
  className?: string;
}) {
  const n = Math.max(1, count);
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(320);
  /** While a finger turns it or it spins on: where it is, in LEDs (between ticks too). Else it shows `value`. */
  const [live, setLive] = useState<number | null>(null);
  const drag = useRef<{ id: number; x: number; y: number; from: number; on: boolean; samples: { t: number; x: number }[] } | null>(null);
  const spin = useRef(0);
  /** Where it is while it turns (as `live`, without waiting for a render). */
  const at = useRef(value);
  const last = useRef(value);
  last.current = live == null ? value : last.current;
  const change = useRef(onChange);
  change.current = onChange;

  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setWidth(el.clientWidth || 320));
    ro.observe(el);
    // A sideways swipe on a trackpad (or a tilt of the mouse wheel) turns it too; an up and down one scrolls the page.
    let acc = 0;
    const onWheel = (e: WheelEvent) => {
      if (Math.abs(e.deltaX) <= Math.abs(e.deltaY)) return;
      e.preventDefault();
      acc += e.deltaX;
      const steps = Math.trunc(acc / spacing);
      if (!steps) return;
      acc -= steps * spacing;
      const next = Math.max(0, Math.min(n - 1, last.current + steps));
      if (next !== last.current) change.current((last.current = next));
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => {
      ro.disconnect();
      el.removeEventListener('wheel', onWheel);
    };
  }, [n, spacing]);
  useEffect(() => () => cancelAnimationFrame(spin.current), []);

  /** Moves the wheel to `p` (LEDs), telling the page when it reaches another LED. */
  const to = (p: number) => {
    at.current = p;
    setLive(p);
    const led = Math.round(p);
    if (led !== last.current) change.current((last.current = led));
  };
  const stop = () => {
    cancelAnimationFrame(spin.current);
    spin.current = 0;
  };
  const settle = () => {
    stop();
    setLive(null);
  };

  const onDown = (e: React.PointerEvent) => {
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    // A tap on a spinning wheel stops it where it is.
    const spinning = spin.current !== 0;
    stop();
    if (spinning) setLive(null);
    at.current = last.current;
    drag.current = { id: e.pointerId, x: e.clientX, y: e.clientY, from: last.current, on: false, samples: [{ t: e.timeStamp, x: e.clientX }] };
  };
  const onMove = (e: React.PointerEvent) => {
    const d = drag.current;
    if (!d || d.id !== e.pointerId) return;
    const dx = e.clientX - d.x;
    if (!d.on) {
      // Not until it is clearly a sideways drag: a tap, or a finger scrolling the panel, does nothing.
      if (Math.abs(dx) < SLOP || Math.abs(dx) < Math.abs(e.clientY - d.y)) return;
      d.on = true;
      d.x += Math.sign(dx) * SLOP;
      (e.currentTarget as HTMLElement).setPointerCapture?.(e.pointerId);
    }
    d.samples.push({ t: e.timeStamp, x: e.clientX });
    if (d.samples.length > 8) d.samples.shift();
    to(wheelPos(d.from, e.clientX - d.x, spacing, n));
  };
  const onUp = (e: React.PointerEvent) => {
    const d = drag.current;
    if (!d || d.id !== e.pointerId) return;
    drag.current = null;
    if (!d.on) return;
    // The speed over the last moment of the drag: a flick spins it on.
    const recent = d.samples.filter((s) => e.timeStamp - s.t < 100);
    const first = recent[0] ?? d.samples[0];
    const dt = e.timeStamp - first.t;
    let v = dt > 0 && e.type === 'pointerup' ? (e.clientX - first.x) / dt : 0;
    v = Math.max(-MAX_SPEED, Math.min(MAX_SPEED, v));
    let p = at.current;
    if (Math.abs(v) < 0.15) {
      to(Math.round(p));
      return settle();
    }
    let t0 = performance.now();
    const step = (t: number) => {
      const ms = Math.min(50, t - t0);
      t0 = t;
      p -= (v * ms) / spacing;
      v *= Math.pow(FRICTION, ms);
      if (p <= 0 || p >= n - 1 || Math.abs(v) < 0.02) {
        to(Math.max(0, Math.min(n - 1, Math.round(p))));
        return settle();
      }
      to(p);
      spin.current = requestAnimationFrame(step);
    };
    spin.current = requestAnimationFrame(step);
  };

  const pos = live ?? value;
  const span = Math.ceil(width / 2 / spacing) + 1;
  const ticks: number[] = [];
  for (let i = Math.max(0, Math.floor(pos) - span); i <= Math.min(n - 1, Math.ceil(pos) + span); i++) ticks.push(i);
  const major = spacing >= 12 ? 10 : 20;

  return (
    <div
      ref={box}
      role="slider"
      tabIndex={0}
      aria-label="Blinking LED: drag sideways to turn"
      aria-valuemin={0}
      aria-valuemax={n - 1}
      aria-valuenow={Math.round(pos)}
      aria-valuetext={label(Math.round(pos))}
      title="Drag sideways to move the LED; flick to spin. A tap does nothing."
      onPointerDown={onDown}
      onPointerMove={onMove}
      onPointerUp={onUp}
      onPointerCancel={onUp}
      onLostPointerCapture={onUp}
      className={cn(
        'relative h-14 cursor-grab touch-pan-y overflow-hidden rounded-lg bg-stone-900 select-none active:cursor-grabbing dark:bg-black',
        'focus-visible:ring-2 focus-visible:ring-red-500 focus-visible:outline-none',
        className
      )}
      style={{
        // The edges fade away, as a wheel turning out of sight.
        maskImage: 'linear-gradient(to right, transparent, black 18%, black 82%, transparent)',
        WebkitMaskImage: 'linear-gradient(to right, transparent, black 18%, black 82%, transparent)'
      }}
    >
      {ticks.map((i) => {
        const big = i % major === 0 || i === 0 || i === n - 1;
        const x = (i - pos) * spacing;
        return (
          <div key={i} className="pointer-events-none absolute top-0 bottom-0" style={{ left: '50%', transform: `translateX(${x}px)` }}>
            <div className={cn('absolute top-1.5 w-px -translate-x-1/2', big ? 'h-6 bg-white/70' : i % 5 === 0 ? 'h-4 bg-white/45' : 'h-3 bg-white/25')} />
            {marked?.has(i) ? <div className="absolute top-8 size-2 -translate-x-1/2 rounded-full bg-amber-400" /> : null}
            {big && Math.abs(i - pos) > 0.6 ? <div className="absolute bottom-1 -translate-x-1/2 text-[10px] leading-none font-medium text-white/60 tabular-nums">{label(i)}</div> : null}
          </div>
        );
      })}
      {/* The LED that blinks: the one under the red line. */}
      <div className="pointer-events-none absolute top-0 bottom-0 left-1/2 w-0.5 -translate-x-1/2 bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.9)]" />
      <div className="pointer-events-none absolute top-0 left-1/2 size-0 -translate-x-1/2 border-x-[6px] border-t-[7px] border-x-transparent border-t-red-500" />
    </div>
  );
}
