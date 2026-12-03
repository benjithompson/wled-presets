import { useCallback, useEffect, useRef, useState } from 'react';
import type React from 'react';
import { Mic, MicOff } from 'lucide-react';
import type { GameStatus, Layout } from '../../../shared/layout.ts';
import { hex } from '../../../shared/color.ts';
import { SOUND_HZ, VOLUME_STOPS, type SoundSample } from '../../../shared/sound.ts';
import { bandDb, rmsDb, SoundMeter } from '../lib/soundMeter.ts';
import type { PlayMessage } from '../yard/usePlaySocket.ts';
import { Cabinet, GameScreen } from './GameWindow.tsx';
import { cn } from '../lib/utils.ts';

// Sound Waves on the phone: the yard, a big microphone button and a meter of what it hears. While
// the microphone is on, the phone listens and sends what it hears to the lights, SOUND_HZ times
// a second; the screen stays awake, since a phone that sleeps stops listening.

/** The bass that carries the beat, and the treble that makes the glitter (Hz). */
const BASS = [35, 150] as const;
const TREBLE = [4000, 12000] as const;

/** The volume's colors, quiet to loud, as on the lights. */
const GRADIENT = `linear-gradient(to right, ${VOLUME_STOPS.map((c) => hex(c)).join(', ')})`;

type MicState = { state: 'off' } | { state: 'starting' } | { state: 'on' } | { state: 'error'; text: string };

/** Listens to the microphone while on, and calls `heard` with each sample. */
function useMicrophone(heard: (s: SoundSample) => void) {
  const [mic, setMic] = useState<MicState>({ state: 'off' });
  const stopRef = useRef<(() => void) | null>(null);
  const heardRef = useRef(heard);
  heardRef.current = heard;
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
      const sample = meter.step(rmsDb(wave), bandDb(bins, rate, analyser.fftSize, ...BASS), bandDb(bins, rate, analyser.fftSize, ...TREBLE), performance.now() / 1000);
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
  const cover = useRef<HTMLDivElement>(null);
  const dot = useRef<HTMLDivElement>(null);
  const { mic, start, stop } = useMicrophone((s) => {
    send({ type: 'sound', ...s });
    if (cover.current) cover.current.style.transform = `scaleX(${1 - s.level})`;
    if (s.beat && dot.current) dot.current.animate([{ opacity: 1, transform: 'scale(1.4)' }, { opacity: 0.15, transform: 'scale(1)' }], { duration: 300, easing: 'ease-out' });
  });
  const on = mic.state === 'on';
  useEffect(() => {
    if (!on && cover.current) cover.current.style.transform = 'scaleX(1)';
  }, [on]);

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

      {/* What the phone hears, in the colors the lights play it in. */}
      <div className="mx-auto flex w-full max-w-md items-center gap-3" aria-hidden>
        <div className="relative h-3 flex-1 overflow-hidden rounded-full bg-white/10">
          <div className="absolute inset-0 rounded-full" style={{ backgroundImage: GRADIENT }} />
          <div ref={cover} className="absolute inset-0 origin-right bg-neutral-900 transition-transform duration-75 ease-linear" style={{ transform: 'scaleX(1)' }} />
        </div>
        <div ref={dot} className="size-3 rounded-full bg-white opacity-15" />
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
