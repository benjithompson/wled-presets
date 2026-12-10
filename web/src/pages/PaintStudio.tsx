import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type React from 'react';
import { BrushCleaning, Eraser, Lock, LockOpen, PaintBucket, Shrink, Undo2, WandSparkles } from 'lucide-react';
import type { GameStatus, Layout } from '../../../shared/layout.ts';
import { ERASER, PAINT_BUTTONS, PAINT_COLORS, PAINT_EFFECTS, PAINT_MAX_POINTS, type PaintStroke } from '../../../shared/paint.ts';
import { YardView } from '../yard/YardView.tsx';
import { coverBox, ledBox } from '../yard/views.ts';
import type { PlayMessage } from '../yard/usePlaySocket.ts';
import { clampCam, panBy, pinch, viewBoxOf, wheelFactor, zoomAt, type Cam, type Pair } from '../yard/camera.ts';
import { Cabinet } from './GameWindow.tsx';
import { HoldRing } from '../components/HoldRing.tsx';
import { FingerPicker, isPalm } from '../yard/paintFingers.ts';
import { haptic } from '../lib/haptic.ts';
import { cn } from '../lib/utils.ts';

// Light Painter on the phone: the yard to paint on with a finger, and a paint box under it made
// for a small child: big round colors, effects as pictures, and a few big tools. Nothing here
// needs reading, and nothing breaks when a whole hand lands on the screen: the page does not
// scroll or zoom, the view stays put until a grown-up unlocks it, and a choice is made the
// moment a finger touches it.

/** The brushes: a radius in CSS pixels on the picture (so a brush is the same size on any phone). */
const BRUSHES = { small: 14, big: 34 } as const;
type Tool = keyof typeof BRUSHES | 'fill';
/** How often a moving finger sends what it painted (a message holds every point since the last). */
const SEND_MS = 40;

type Choice = { color: string; effect: string; tool: Tool };

export function PaintStudio({
  layout,
  getFrame,
  status,
  send,
  banner
}: {
  layout: Layout;
  getFrame: () => Uint8Array | null;
  status: GameStatus;
  send: (m: PlayMessage) => void;
  banner?: React.ReactNode;
}) {
  const [choice, setChoice] = useState<Choice>({ color: 'pink', effect: 'twinkle', tool: 'big' });
  const pad = status.paint;
  const erasing = choice.color === ERASER;
  const swatch = PAINT_COLORS.find((c) => c.id === choice.color)?.css ?? '#fff';
  const tap = (button: string) => {
    send({ type: 'input', action: 'press', button });
    send({ type: 'input', action: 'release', button });
  };
  const root = useRef<HTMLDivElement>(null);
  useNoPageGestures(root);

  return (
    // No touch here scrolls, zooms or swipes the page: the screen paints and the buttons choose.
    <div ref={root} className="flex min-h-0 flex-1 touch-none flex-col gap-2 select-none [-webkit-touch-callout:none] short:flex-row short:gap-3" onContextMenu={(e) => e.preventDefault()}>
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        <Cabinet className="border-white/10">
          <PaintScreen layout={layout} getFrame={getFrame} choice={choice} swatch={swatch} send={send} />
        </Cabinet>
      </div>

      <div className="flex shrink-0 flex-col gap-2 short:w-[54%] short:justify-center short:gap-1.5">
        {banner}
        <p className="text-center text-base leading-snug font-bold tracking-tight text-balance sm:text-xl short:text-sm" aria-live="polite">
          {status.message}
        </p>

        {/* Colors: big round swatches, two rows on a phone. Each fills its whole cell, so a finger between two still picks one. */}
        <div role="radiogroup" aria-label="Colors" className="mx-auto grid w-full max-w-2xl grid-cols-6 sm:grid-cols-11 short:grid-cols-6">
          {PAINT_COLORS.map((c) => {
            const on = c.id === choice.color;
            return (
              <button key={c.id} type="button" role="radio" aria-checked={on} aria-label={c.name} title={c.name} {...choose(() => setChoice((s) => ({ ...s, color: c.id })))} className="group grid place-items-center p-1 short:p-0.5">
                <span
                  style={{ background: c.css, boxShadow: on && c.id !== ERASER ? `0 0 18px 2px ${c.id === 'rainbow' ? '#f0abfc' : c.css}` : undefined }}
                  className={cn(
                    'grid aspect-square w-full max-w-14 place-items-center rounded-full transition short:max-w-11',
                    on ? 'scale-110 ring-4 ring-white' : 'ring-2 ring-white/15 group-active:scale-95',
                    c.id === ERASER && 'text-white/80'
                  )}
                >
                  {c.id === ERASER ? <Eraser className="size-5" /> : null}
                </span>
              </button>
            );
          })}
        </div>

        {/* Effects: a picture each. */}
        <div role="radiogroup" aria-label="Effects" className={cn('mx-auto grid w-full max-w-2xl grid-cols-6 gap-1.5 transition', erasing && 'opacity-40')}>
          {PAINT_EFFECTS.map((e) => {
            const on = e.id === choice.effect;
            return (
              <button
                key={e.id}
                type="button"
                role="radio"
                aria-checked={on}
                {...choose(() => setChoice((s) => ({ ...s, effect: e.id, color: s.color === ERASER ? 'pink' : s.color })))}
                className={cn('flex flex-col items-center gap-0.5 rounded-2xl py-1.5 transition short:py-1', on ? 'bg-white/20 ring-2 ring-white' : 'bg-white/5 ring-1 ring-white/10 active:scale-95')}
              >
                <span className="text-2xl leading-none sm:text-3xl short:text-xl" aria-hidden>
                  {e.icon}
                </span>
                <span className="text-[10px] font-semibold text-white/70 sm:text-xs short:text-[10px]">{e.name}</span>
              </button>
            );
          })}
        </div>

        {/* Tools: the brushes and the fill bucket, then undo, surprise and clear. */}
        <div className="mx-auto flex w-full max-w-2xl items-stretch justify-center gap-1.5">
          <div role="radiogroup" aria-label="Brush" className="flex flex-[3] gap-1.5">
            {(['small', 'big', 'fill'] as const).map((t) => {
              const on = t === choice.tool;
              const label = t === 'small' ? 'Thin brush' : t === 'big' ? 'Fat brush' : 'Fill';
              return (
                <button
                  key={t}
                  type="button"
                  role="radio"
                  aria-checked={on}
                  aria-label={label}
                  title={label}
                  {...choose(() => setChoice((s) => ({ ...s, tool: t })))}
                  className={cn('grid h-14 flex-1 place-items-center rounded-2xl transition short:h-12', on ? 'bg-white/20 ring-2 ring-white' : 'bg-white/5 ring-1 ring-white/10 active:scale-95')}
                >
                  {t === 'fill' ? (
                    <PaintBucket className="size-7" style={{ color: erasing ? undefined : swatch.startsWith('#') ? swatch : '#f0abfc' }} />
                  ) : (
                    <span className="rounded-full ring-2 ring-white/40" style={{ background: erasing ? '#57534e' : swatch, width: t === 'small' ? 12 : 30, height: t === 'small' ? 12 : 30 }} />
                  )}
                </button>
              );
            })}
          </div>
          <span className="w-1" />
          <ToolButton label="Undo" disabled={!pad?.canUndo} onPress={() => tap(PAINT_BUTTONS.undo)}>
            <Undo2 className="size-7" />
          </ToolButton>
          <ToolButton label="Surprise!" onPress={() => tap(PAINT_BUTTONS.surprise)} className="bg-gradient-to-br from-fuchsia-500/40 via-amber-400/30 to-sky-500/40">
            <WandSparkles className="size-7 text-amber-200" />
          </ToolButton>
          <ToolButton label="Clear all" disabled={pad?.empty} onPress={() => tap(PAINT_BUTTONS.clear)}>
            <BrushCleaning className="size-7" />
          </ToolButton>
        </div>
      </div>
    </div>
  );
}

/**
 * A paint box choice that is chosen the moment a finger lands on it, with a tick under the
 * finger: an unsteady finger that slides, or a second one somewhere else, cannot lose the tap
 * as it would lose a click. A palm (a touch too big for a finger) chooses nothing.
 */
function choose(pick: () => void) {
  return {
    onPointerDown: (e: React.PointerEvent) => {
      if (e.button > 0 || (e.pointerType === 'touch' && isPalm(e))) return;
      e.preventDefault();
      pick();
      haptic();
    },
    onKeyDown: byKey(pick)
  };
}

/**
 * A paint box action (undo, surprise, clear): it happens when the finger lifts, anywhere near the
 * button it landed on, whatever other fingers do meanwhile. A palm does nothing.
 */
function ToolButton({ label, disabled, onPress, className, children }: { label: string; disabled?: boolean; onPress: () => void; className?: string; children: React.ReactNode }) {
  const finger = useRef<number | null>(null);
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      disabled={disabled}
      onPointerDown={(e) => {
        if (e.button > 0 || finger.current != null || (e.pointerType === 'touch' && isPalm(e))) return;
        e.preventDefault();
        e.currentTarget.setPointerCapture?.(e.pointerId);
        finger.current = e.pointerId;
        haptic();
      }}
      onPointerUp={(e) => {
        if (finger.current !== e.pointerId) return;
        finger.current = null;
        const r = e.currentTarget.getBoundingClientRect();
        const near = e.clientX > r.left - SLACK_PX && e.clientX < r.right + SLACK_PX && e.clientY > r.top - SLACK_PX && e.clientY < r.bottom + SLACK_PX;
        if (near && !disabled) onPress();
      }}
      onPointerCancel={(e) => finger.current === e.pointerId && (finger.current = null)}
      onKeyDown={byKey(onPress)}
      className={cn('grid h-14 flex-1 place-items-center rounded-2xl bg-white/5 ring-1 ring-white/10 transition active:scale-95 disabled:opacity-30 short:h-12', className)}
    >
      {children}
    </button>
  );
}

/**
 * The keyboard (Enter or Space) presses these buttons. They do not use click events: the click
 * after a touch would press them a second time, and Chrome gives it no sign that a finger made it.
 */
const byKey = (run: () => void) => (e: React.KeyboardEvent) => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  e.preventDefault();
  if (!e.repeat) run();
};

/** How far outside its button a finger can lift and still press it (CSS pixels). */
const SLACK_PX = 24;

/**
 * While Light Painter is open, the browser's own touch gestures are off on the whole page:
 * pinching the page, double-tap zoom, pulling it down, and (where the browser lets a page stop it)
 * swiping in from the edge to go back. The phone's own gestures (the home bar, Android's back
 * swipe) cannot be stopped from a web page: Guided Access (iPhone) or screen pinning (Android)
 * does that.
 */
function useNoPageGestures(root: React.RefObject<HTMLDivElement | null>) {
  useEffect(() => {
    const html = document.documentElement;
    html.classList.add('paint-lock');
    const stop = (e: Event) => e.preventDefault();
    // Safari: a pinch anywhere would zoom the page.
    document.addEventListener('gesturestart', stop);
    document.addEventListener('gesturechange', stop);
    // Two fingers moving anywhere on the page never zoom or scroll it.
    const many = (e: TouchEvent) => e.touches.length > 1 && e.cancelable && e.preventDefault();
    document.addEventListener('touchmove', many, { passive: false });
    // Safari goes back on a swipe in from the left edge (and forward from the right) unless the
    // touch that starts it is stopped. Only inside the paint box: the header's links still work.
    const el = root.current;
    const edge = (e: TouchEvent) => {
      const t = e.changedTouches[0];
      if (t && (t.clientX < EDGE_PX || t.clientX > window.innerWidth - EDGE_PX) && e.cancelable) e.preventDefault();
    };
    el?.addEventListener('touchstart', edge, { passive: false });
    return () => {
      html.classList.remove('paint-lock');
      document.removeEventListener('gesturestart', stop);
      document.removeEventListener('gesturechange', stop);
      document.removeEventListener('touchmove', many);
      el?.removeEventListener('touchstart', edge);
    };
  }, [root]);
}

/** A touch that starts this close to the left or right edge of the screen could be a back swipe. */
const EDGE_PX = 28;

/** A finger painting: its stroke, and the points it passed that are not sent yet. */
interface Stroke {
  pointer: number;
  start: boolean;
  points: number[];
  /** A touch waits this long (ms timestamp) before it paints: it may be the first finger of a pinch, or a hand resting. */
  sendAt: number;
}

/** A touch is held back this long, so a pinch (or a touch that a second one takes over) leaves no dot. */
const HOLD_MS = 90;
/** Zoomed in at most this many times closer than all the lights. */
const CLOSEST = 8;
/** The lock opens after a finger holds it this long, so a small child cannot open it by tapping. */
const UNLOCK_MS = 1200;
/** An open lock closes by itself after this long without a zoom or a pan. */
const RELOCK_MS = 20_000;

/**
 * The yard, zoomed in on its lights like a game's screen, and painted on with a finger, which
 * sends the points it passes (layout units) a few times a second.
 *
 * The view is locked at first: one finger paints, and no other touch zooms, pans or paints (see
 * paintFingers.ts). Holding the lock button opens it: then two fingers zoom (pinch) and pan, and
 * on a computer the wheel zooms at the pointer and the right or middle button pans. Tapping the
 * lock closes it again, keeping the view where it is, and it closes by itself when left open.
 */
function PaintScreen({ layout, getFrame, choice, swatch, send }: { layout: Layout; getFrame: () => Uint8Array | null; choice: Choice; swatch: string; send: (m: PlayMessage) => void }) {
  const ref = useRef<HTMLDivElement>(null);
  const [px, setPx] = useState({ w: 0, h: 0 });
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setPx({ w: e.contentRect.width, h: e.contentRect.height }));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const lights = useMemo(() => ledBox(layout, 'front', [-480, 480]), [layout]);
  /** All the lights, filling the screen: as far out as the camera goes, and as far as it pans. */
  const bounds = px.w && px.h ? coverBox(lights, px.w / px.h) : null;
  const far: Cam | null = bounds ? { cx: bounds.x + bounds.w / 2, cy: bounds.y + bounds.h / 2, k: bounds.w / px.w } : null;
  /** The camera; null: all the lights. */
  const [cam, setCam] = useState<Cam | null>(null);
  const shown = far && bounds ? clampCam(cam ?? far, px, far, bounds, CLOSEST) : null;
  const vb = shown ? viewBoxOf(shown, px) : null;
  const zoomed = !!(shown && far && shown.k < far.k * 0.98);

  /** Zoom and pan are on (the lock is open). */
  const [open, setOpen] = useState(false);
  const openRef = useRef(open);
  openRef.current = open;
  /** When the view last moved while open (ms timestamp), for closing the lock by itself. */
  const lastMove = useRef(0);

  const view = useRef({ shown, far, bounds, px });
  view.current = { shown, far, bounds, px };
  const choiceRef = useRef(choice);
  choiceRef.current = choice;
  /** Sets the camera, kept on the lights. */
  const moveTo = useCallback((c: Cam) => {
    const { far: f, bounds: b, px: p } = view.current;
    lastMove.current = performance.now();
    if (f && b) setCam(clampCam(c, p, f, b, CLOSEST));
  }, []);

  /** Every pointer down on the picture, where it is (pixels in the pane). */
  const pointers = useRef(new Map<number, { x: number; y: number }>());
  const stroke = useRef<Stroke | null>(null);
  const gesture = useRef<{ ids: [number, number]; from: Pair; start: Cam } | null>(null);
  /** Open: after a pinch, the fingers left down do not paint until all of them lift. */
  const locked = useRef(false);
  /** Locked: which touch paints. */
  const fingers = useRef(new FingerPicker());
  const mousePan = useRef<{ id: number; x: number; y: number } | null>(null);
  /** The circle under the painting finger, in pixels. */
  const [ring, setRing] = useState<{ x: number; y: number } | null>(null);
  const radiusPx = choice.tool === 'fill' ? 18 : BRUSHES[choice.tool];

  /** A pane pixel in layout units. */
  const toLayout = (p: { x: number; y: number }) => {
    const { shown: c, px: size } = view.current;
    if (!c) return null;
    const b = viewBoxOf(c, size);
    return { x: b.x + (p.x / size.w) * b.w, y: b.y + (p.y / size.h) * b.h };
  };

  const flush = useCallback(
    (s: Stroke, force = false) => {
      if (!s.points.length || (!force && performance.now() < s.sendAt)) return;
      const c = choiceRef.current;
      const k = view.current.shown?.k ?? 1;
      const m: PaintStroke = { finger: 0, start: s.start, points: s.points, radius: (c.tool === 'fill' ? 18 : BRUSHES[c.tool]) * k, color: c.color, effect: c.effect, fill: c.tool === 'fill' };
      send({ type: 'paint', ...m });
      if (s.start) navigator.vibrate?.(10);
      s.start = false;
      s.points = [];
    },
    [send]
  );

  // While a finger paints, what it passed goes out every SEND_MS.
  useEffect(() => {
    const t = setInterval(() => stroke.current && flush(stroke.current), SEND_MS);
    return () => clearInterval(t);
  }, [flush]);

  // An open lock closes by itself when nobody has zoomed or panned for a while.
  useEffect(() => {
    if (!open) return;
    lastMove.current = performance.now();
    const t = setInterval(() => {
      if (!gesture.current && !mousePan.current && performance.now() - lastMove.current > RELOCK_MS) setOpen(false);
    }, 1000);
    return () => clearInterval(t);
  }, [open]);

  // Locking (or unlocking) starts over: no pinch goes on, and the fingers down now paint nothing.
  useEffect(() => {
    gesture.current = null;
    mousePan.current = null;
    fingers.current.reset();
    for (const id of pointers.current.keys()) fingers.current.ignored.add(id);
    locked.current = pointers.current.size > 0;
  }, [open]);

  // The wheel (or a trackpad pinch) zooms at the pointer while the lock is open. React's wheel
  // events cannot be stopped from scrolling the page, so this one is added by hand.
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const wheel = (e: WheelEvent) => {
      const { shown: c, px: size } = view.current;
      e.preventDefault();
      if (!c || !openRef.current) return;
      const r = el.getBoundingClientRect();
      moveTo(zoomAt(c, size, { x: e.clientX - r.left, y: e.clientY - r.top }, wheelFactor(e)));
    };
    // Safari's own pinch events would zoom the whole page instead of the picture.
    const gesture = (e: Event) => e.preventDefault();
    el.addEventListener('wheel', wheel, { passive: false });
    el.addEventListener('gesturestart', gesture);
    el.addEventListener('gesturechange', gesture);
    return () => {
      el.removeEventListener('wheel', wheel);
      el.removeEventListener('gesturestart', gesture);
      el.removeEventListener('gesturechange', gesture);
    };
  }, [moveTo]);

  const at = (e: React.PointerEvent) => {
    const r = ref.current!.getBoundingClientRect();
    return { x: e.clientX - r.left, y: e.clientY - r.top };
  };
  const pairOf = (ids: [number, number]): Pair | null => {
    const a = pointers.current.get(ids[0]);
    const b = pointers.current.get(ids[1]);
    return a && b ? [{ ...a }, { ...b }] : null;
  };

  /** The painting finger stops: what it painted goes out, unless it never really started (a pinch, or a touch taken over). */
  const endStroke = (keep: boolean) => {
    const s = stroke.current;
    if (!s) return;
    if (keep || !s.start) flush(s, true);
    stroke.current = null;
    setRing(null);
  };

  const startStroke = (e: React.PointerEvent, p: { x: number; y: number }) => {
    const q = toLayout(p);
    if (!q) return;
    stroke.current = { pointer: e.pointerId, start: true, points: [q.x, q.y], sendAt: e.pointerType === 'touch' ? performance.now() + HOLD_MS : 0 };
    flush(stroke.current);
    setRing(p);
  };

  const down = (e: React.PointerEvent) => {
    e.preventDefault();
    e.currentTarget.setPointerCapture?.(e.pointerId);
    const p = at(e);
    // The right or middle mouse button pans (when the lock is open).
    if (e.pointerType === 'mouse' && e.button !== 0) {
      if (openRef.current) mousePan.current = { id: e.pointerId, ...p };
      return;
    }
    pointers.current.set(e.pointerId, p);
    if (!openRef.current) {
      const pick = fingers.current.down({ id: e.pointerId, ...p, width: e.pointerType === 'touch' ? e.width : 0, height: e.pointerType === 'touch' ? e.height : 0 });
      if (!pick.paint) return;
      // A touch that rested still (a thumb, a hand) hands over to this one: its dot is kept only if it was already sent.
      if (pick.replaces != null) endStroke(false);
      startStroke(e, p);
      return;
    }
    if (pointers.current.size === 2 && view.current.shown) {
      // A second finger: this is a pinch, not painting. A first touch that has not painted yet
      // is dropped; one that has keeps what it painted.
      endStroke(false);
      const ids = [...pointers.current.keys()] as [number, number];
      gesture.current = { ids, from: pairOf(ids)!, start: view.current.shown };
      locked.current = true;
      return;
    }
    if (pointers.current.size > 1 || locked.current) return;
    startStroke(e, p);
  };

  const move = (e: React.PointerEvent) => {
    const p = at(e);
    const pan = mousePan.current;
    if (pan && pan.id === e.pointerId) {
      const c = view.current.shown;
      if (c) moveTo(panBy(c, p.x - pan.x, p.y - pan.y));
      mousePan.current = { id: pan.id, ...p };
      return;
    }
    if (!pointers.current.has(e.pointerId)) return;
    pointers.current.set(e.pointerId, p);
    if (!openRef.current) fingers.current.move({ id: e.pointerId, ...p });
    const g = gesture.current;
    if (g) {
      const to = pairOf(g.ids);
      if (to) moveTo(pinch(g.start, view.current.px, g.from, to));
      return;
    }
    const s = stroke.current;
    if (!s || s.pointer !== e.pointerId) return;
    const q = toLayout(p);
    if (!q) return;
    s.points.push(q.x, q.y);
    if (s.points.length >= PAINT_MAX_POINTS * 2) flush(s, true);
    setRing(p);
  };

  const up = (e: React.PointerEvent) => {
    if (mousePan.current?.id === e.pointerId) {
      mousePan.current = null;
      return;
    }
    if (!pointers.current.delete(e.pointerId)) return;
    fingers.current.up(e.pointerId);
    // A quick tap paints, even before its wait is over.
    if (stroke.current?.pointer === e.pointerId) endStroke(true);
    if (gesture.current?.ids.includes(e.pointerId)) gesture.current = null;
    if (!pointers.current.size) locked.current = false;
  };

  return (
    <div
      ref={ref}
      className="relative min-h-0 flex-1 cursor-crosshair touch-none overflow-hidden rounded-2xl ring-1 ring-white/10 select-none [-webkit-touch-callout:none]"
      onPointerDown={down}
      onPointerMove={move}
      onPointerUp={up}
      onPointerCancel={up}
      onLostPointerCapture={up}
      onContextMenu={(e) => e.preventDefault()}
    >
      {vb ? <YardView layout={layout} getFrame={getFrame} fill edge={false} viewBox={vb} /> : null}
      {ring ? (
        <span
          className="pointer-events-none absolute rounded-full border-2 border-white/80"
          style={{
            left: ring.x - radiusPx,
            top: ring.y - radiusPx,
            width: radiusPx * 2,
            height: radiusPx * 2,
            background: choice.color === ERASER ? 'rgba(0,0,0,0.35)' : swatch,
            opacity: 0.45,
            boxShadow: '0 0 16px rgba(255,255,255,0.5)'
          }}
        />
      ) : null}
      <ViewLock open={open} onChange={setOpen} />
      {open && zoomed ? (
        <button
          type="button"
          aria-label="See all the lights"
          title="See all the lights"
          onPointerDown={(e) => e.stopPropagation()}
          onClick={() => setCam(null)}
          className="absolute top-2 right-2 grid size-11 touch-manipulation place-items-center rounded-full bg-black/60 text-white ring-1 ring-white/25 backdrop-blur transition active:scale-95"
        >
          <Shrink className="size-5" />
        </button>
      ) : null}
    </div>
  );
}

/**
 * The lock in the screen's corner. Locked, a finger has to hold it (a ring fills) to open it;
 * a tap only shows how. Open, a tap closes it. A short hint says what to do for a moment.
 */
function ViewLock({ open, onChange }: { open: boolean; onChange: (open: boolean) => void }) {
  const [holding, setHolding] = useState(false);
  const [hint, setHint] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const hintTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(
    () => () => {
      clearTimeout(timer.current);
      clearTimeout(hintTimer.current);
    },
    []
  );
  const showHint = () => {
    setHint(true);
    clearTimeout(hintTimer.current);
    hintTimer.current = setTimeout(() => setHint(false), 2500);
  };
  const letGo = () => {
    if (!timer.current) return;
    clearTimeout(timer.current);
    timer.current = undefined;
    setHolding(false);
    showHint();
  };
  const label = open ? 'Lock the view' : 'Hold to unlock zoom and pan';
  return (
    <>
      <button
        type="button"
        aria-label={label}
        title={label}
        aria-pressed={!open}
        onPointerDown={(e) => {
          e.stopPropagation();
          e.preventDefault();
          if (e.button > 0) return;
          if (open) {
            onChange(false);
            haptic();
            return;
          }
          e.currentTarget.setPointerCapture?.(e.pointerId);
          setHolding(true);
          setHint(false);
          timer.current = setTimeout(() => {
            timer.current = undefined;
            setHolding(false);
            onChange(true);
            showHint();
            haptic(30);
          }, UNLOCK_MS);
        }}
        onPointerUp={letGo}
        onPointerCancel={letGo}
        // The keyboard toggles it at once.
        onKeyDown={byKey(() => onChange(!open))}
        className={cn(
          'absolute top-2 left-2 grid size-11 place-items-center rounded-full ring-1 backdrop-blur transition',
          open ? 'bg-amber-400/25 text-amber-200 ring-amber-300/60' : 'bg-black/50 text-white/55 ring-white/20'
        )}
      >
        {open ? <LockOpen className="size-5" /> : <Lock className="size-5" />}
      </button>
      {holding ? <HoldRing x={30} y={30} ms={UNLOCK_MS} /> : null}
      {hint ? (
        <span className="pointer-events-none absolute top-3.5 left-15 rounded-full bg-black/70 px-2.5 py-1 text-xs font-medium text-white/80 ring-1 ring-white/15 backdrop-blur">
          {open ? 'Pinch to zoom · tap the lock when done' : 'Hold the lock to zoom'}
        </span>
      ) : null}
    </>
  );
}
