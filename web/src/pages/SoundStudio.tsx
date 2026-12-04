import { useCallback, useEffect, useRef, useState } from 'react';
import type React from 'react';
import { AudioLines, Droplets, Mic, MicOff, Shuffle, Sparkles, Waves, Zap, type LucideIcon } from 'lucide-react';
import type { GameStatus, Layout } from '../../../shared/layout.ts';
import { hex } from '../../../shared/color.ts';
import { bandColor, bandEdges, DEFAULT_SOUND_TUNING, SOUND_BANDS, SOUND_HZ, SOUND_VISUALS, type SoundSample, type SoundTuning, type SoundVisual } from '../../../shared/sound.ts';
import { bandDb, rmsDb, SoundMeter, voicePitch } from '../lib/soundMeter.ts';
import type { PlayMessage } from '../yard/usePlaySocket.ts';
import { Cabinet, GameScreen } from './GameWindow.tsx';
import { cn } from '../lib/utils.ts';

// Sound Waves on the phone: the yard, a big microphone button and a meter of what it hears. While
// the microphone is on, the phone listens and sends what it hears to the lights, SOUND_HZ times
// a second; the screen stays awake, since a phone that sleeps stops listening.

/** The bass that carries the beat, and the treble that makes the glitter (Hz). */
const BASS = [35, 150] as const;
const TREBLE = [4000, 12000] as const;

/** The spectrum's bands (Hz), and their colors, as on the lights. */
const BANDS = Array.from({ length: SOUND_BANDS }, (_, k) => bandEdges(k));
const BAND_CSS = BANDS.map((_, k) => hex(bandColor(k)));

const ICONS: Record<SoundVisual, LucideIcon> = { ripple: Waves, spectrum: AudioLines, fountains: Droplets, lasers: Zap, aurora: Sparkles, mix: Shuffle };

type MicState = { state: 'off' } | { state: 'starting' } | { state: 'on' } | { state: 'error'; text: string };

/** Listens to the microphone while on, and calls `heard` with each sample, read with `tuning` (it can change while listening). */
function useMicrophone(heard: (s: SoundSample) => void, tuning: SoundTuning) {
  const [mic, setMic] = useState<MicState>({ state: 'off' });
  const stopRef = useRef<(() => void) | null>(null);
  const heardRef = useRef(heard);
  heardRef.current = heard;
  const tuningRef = useRef(tuning);
  tuningRef.current = tuning;
  /** False once the page left the game: a microphone allowed after that is closed at once. */
  const mounted = useRef(true);

  const stop = useCallback(() => {
    stopRef.current?.();
    stopRef.current = null;
    setMic({ state: 'off' });
  }, []);

  const start = useCallback(async () => {
    if (stopRef.current) return;
    if (!navigator.mediaDevices?.getUserMedia) {
      setMic({ state: 'error', text: window.isSecureContext ? "This browser can't use the microphone." : 'The microphone only works on the https address of this site.' });
      return;
    }
    setMic({ state: 'starting' });
    // The sound engine starts here, in the tap itself: a phone (Safari above all) keeps one that
    // starts later, after the microphone was allowed, silent.
    const ctx = new AudioContext();
    void ctx.resume().catch(() => {});
    let stream: MediaStream;
    try {
      // The raw sound: a phone's call processing would squash the music and cut its beats.
      stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: false, noiseSuppression: false, autoGainControl: false } });
    } catch (e) {
      const denied = e instanceof DOMException && (e.name === 'NotAllowedError' || e.name === 'SecurityError');
      setMic({ state: 'error', text: denied ? 'The microphone was blocked. Allow it for this site in the browser, then try again.' : "Couldn't open the microphone." });
      void ctx.close().catch(() => {});
      return;
    }
    if (!mounted.current) {
      for (const t of stream.getTracks()) t.stop();
      void ctx.close().catch(() => {});
      return;
    }
    const analyser = ctx.createAnalyser();
    analyser.fftSize = 2048;
    analyser.smoothingTimeConstant = 0.2;
    ctx.createMediaStreamSource(stream).connect(analyser);
    // Into the speaker, silenced: some browsers (Safari) only run an analyser that leads somewhere.
    const mute = ctx.createGain();
    mute.gain.value = 0;
    analyser.connect(mute).connect(ctx.destination);
    const wave = new Float32Array(analyser.fftSize);
    const bins = new Float32Array(analyser.frequencyBinCount);
    const meter = new SoundMeter();
    const timer = setInterval(() => {
      analyser.getFloatTimeDomainData(wave);
      analyser.getFloatFrequencyData(bins);
      const rate = ctx.sampleRate;
      const band = (lo: number, hi: number) => bandDb(bins, rate, analyser.fftSize, lo, hi);
      meter.tuning = tuningRef.current;
      const sample = meter.step(rmsDb(wave), band(...BASS), band(...TREBLE), BANDS.map(([lo, hi]) => band(lo, hi)), performance.now() / 1000, voicePitch(bins, rate, analyser.fftSize));
      heardRef.current(sample);
    }, 1000 / SOUND_HZ);
    // Keep the screen awake while listening.
    let lock: WakeLockSentinel | null = null;
    let stopped = false;
    const awake = () => {
      if (stopped || document.visibilityState !== 'visible') return;
      navigator.wakeLock
        ?.request('screen')
        .then((l) => {
          if (stopped) void l.release();
          else lock = l;
        })
        .catch(() => {});
    };
    awake();
    document.addEventListener('visibilitychange', awake);
    stopRef.current = () => {
      stopped = true;
      clearInterval(timer);
      document.removeEventListener('visibilitychange', awake);
      lock?.release().catch(() => {});
      for (const t of stream.getTracks()) t.stop();
      ctx.close().catch(() => {});
    };
    // The phone may take the microphone away (a call, another app): the button shows it is off.
    stream.getAudioTracks()[0]?.addEventListener('ended', () => stop());
    setMic({ state: 'on' });
  }, [stop]);

  // Leaving the game (or the page) turns the microphone off.
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      stopRef.current?.();
      stopRef.current = null;
    };
  }, []);
  return { mic, start, stop };
}

export function SoundStudio({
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
  // The meter is drawn straight into the page, many times a second, not through React.
  const bars = useRef<(HTMLDivElement | null)[]>([]);
  const dot = useRef<HTMLDivElement>(null);
  const { mic, start, stop } = useMicrophone((s) => {
    send({ type: 'sound', ...s });
    s.bands.forEach((v, k) => {
      const el = bars.current[k];
      if (el) el.style.transform = `scaleY(${Math.max(0.06, v)})`;
    });
    if (s.beat && dot.current) dot.current.animate([{ opacity: 1, transform: 'scale(1.4)' }, { opacity: 0.15, transform: 'scale(1)' }], { duration: 300, easing: 'ease-out' });
  }, status.sound?.tuning ?? DEFAULT_SOUND_TUNING);
  const on = mic.state === 'on';
  useEffect(() => {
    if (!on) for (const el of bars.current) if (el) el.style.transform = 'scaleY(0.06)';
  }, [on]);
  const pad = status.sound;
  const pick = (id: SoundVisual) => {
    send({ type: 'setting', id: 'visual', value: id });
    navigator.vibrate?.(10);
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      <div className="flex min-h-52 flex-1 flex-col">
        <Cabinet className="border-white/10">
          <GameScreen layout={layout} getFrame={getFrame} />
        </Cabinet>
      </div>
      {banner}
      <p className="text-center text-base leading-snug font-bold tracking-tight text-balance sm:text-xl" aria-live="polite">
        {on ? status.message : 'Tap the microphone, then play some music near your phone.'}
      </p>

      {/* The looks: one tap plays another on the lights. */}
      <div role="radiogroup" aria-label="Looks" className="mx-auto grid w-full max-w-2xl grid-cols-3 gap-2 sm:grid-cols-6">
        {SOUND_VISUALS.map((v) => {
          const Icon = ICONS[v.id];
          const chosen = pad?.visual === v.id;
          const now = pad?.visual === 'mix' && pad.playing === v.id;
          return (
            <button
              key={v.id}
              type="button"
              role="radio"
              aria-checked={chosen}
              title={v.about}
              onClick={() => pick(v.id)}
              className={cn(
                'flex touch-manipulation flex-col items-center gap-1 rounded-2xl px-2 py-2 text-xs font-bold tracking-wide transition select-none active:scale-95',
                chosen ? 'bg-gradient-to-b from-fuchsia-500/40 to-indigo-600/40 text-white ring-2 ring-fuchsia-300/70' : 'bg-white/5 text-white/70 ring-1 ring-white/10 hover:bg-white/10',
                now && 'ring-2 ring-white/40'
              )}
            >
              <Icon className="size-5" />
              {v.name}
            </button>
          );
        })}
      </div>

      {/* What the phone hears: the spectrum, in the colors the lights play it in, and the beat. */}
      <div className="mx-auto flex h-8 w-full max-w-xs items-end gap-1" aria-hidden>
        {BAND_CSS.map((c, k) => (
          <div
            key={k}
            ref={(el) => {
              bars.current[k] = el;
            }}
            className="h-full flex-1 origin-bottom rounded-t-sm transition-transform duration-75 ease-linear"
            style={{ backgroundColor: c, boxShadow: `0 0 8px ${c}`, transform: 'scaleY(0.06)' }}
          />
        ))}
        <div ref={dot} className="mb-1 ml-2 size-3 shrink-0 self-center rounded-full bg-white opacity-15" />
      </div>

      <div className="flex shrink-0 flex-col items-center gap-2 pb-2">
        <button
          type="button"
          onClick={() => (on ? stop() : void start())}
          disabled={mic.state === 'starting'}
          aria-pressed={on}
          className={cn(
            'grid size-28 touch-manipulation place-items-center rounded-full font-black tracking-wider text-white shadow-2xl ring-4 transition select-none active:scale-95',
            'pointer-fine:h-12 pointer-fine:w-auto pointer-fine:min-w-48 pointer-fine:px-8 pointer-fine:shadow-lg pointer-fine:ring-2',
            on ? 'bg-gradient-to-b from-fuchsia-500 to-indigo-700 shadow-fuchsia-500/40 ring-fuchsia-300/40' : 'bg-gradient-to-b from-indigo-500 to-indigo-800 shadow-indigo-500/30 ring-white/20',
            'disabled:opacity-50'
          )}
        >
          <span className="flex flex-col items-center gap-1 pointer-fine:flex-row pointer-fine:gap-2">
            {on ? <MicOff className="size-8 pointer-fine:size-5" /> : <Mic className={cn('size-8 pointer-fine:size-5', mic.state === 'starting' && 'animate-pulse')} />}
            <span className="text-sm pointer-fine:text-base">{on ? 'STOP' : 'LISTEN'}</span>
          </span>
        </button>
        {mic.state === 'error' ? <p className="max-w-sm text-center text-sm text-amber-200">{mic.text}</p> : null}
      </div>
    </div>
  );
}
