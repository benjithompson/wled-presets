import { useEffect, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { toast } from 'sonner';
import { DEFAULT_SOUND_TUNING, type SoundTuning } from '../../../../shared/sound.ts';
import { Card, CardHeader, Switch } from '../../components/ui.tsx';
import { api } from '../../lib/api.ts';
import { gameLook } from '../../lib/gameLooks.ts';
import { cn, errorText } from '../../lib/utils.ts';

const KEY = ['admin', 'sound-tuning'];

// Admin → Games → Games: how Sound Waves reads the volume. Each change is saved at once and reaches
// a phone that listens now, so it can be tuned by ear while the music plays.
export function SoundCard() {
  const qc = useQueryClient();
  const { data, error } = useQuery({ queryKey: KEY, queryFn: api.soundTuning });
  const saved = data ?? DEFAULT_SOUND_TUNING;
  /** The slider while it moves (saved a moment after it stops). */
  const [moving, setMoving] = useState<number | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => void (timer.current && clearTimeout(timer.current)), []);
  useEffect(() => setMoving(null), [data]);
  const save = useMutation({
    mutationFn: (t: SoundTuning) => api.saveSoundTuning(t),
    onSuccess: (t) => qc.setQueryData(KEY, t),
    onError: (e) => {
      setMoving(null);
      toast.error(errorText(e));
    }
  });
  if (error) return null;
  const look = gameLook('sound');
  const Icon = look.icon;
  const sensitivity = moving ?? saved.sensitivity;

  return (
    <Card className="mb-5">
      <CardHeader
        title={
          <span className="inline-flex items-center gap-2">
            <span className={cn('grid size-6 place-items-center rounded-md bg-gradient-to-br text-white', look.className)}>
              <Icon className="size-3.5" />
            </span>
            Sound Waves: volume
          </span>
        }
        description="How much the volume counts on the lights. They always follow the music's rises and falls. Changes are saved at once and reach a phone that listens now, so you can tune it by ear."
      />
      <div className="grid gap-5 px-5 py-4">
        <div className="flex items-start gap-3">
          <Switch checked={saved.auto} onChange={(auto) => save.mutate({ ...saved, auto })} label="Auto-adjust to the volume" disabled={!data || save.isPending} />
          <div className="text-sm">
            <p className="font-medium">Auto-adjust to the volume</p>
            <p className="text-xs text-stone-500 dark:text-stone-400">Soft music and loud music both move the lights fully. Off: soft sound moves them a little, loud music fully.</p>
          </div>
        </div>
        <div className={cn('text-sm', saved.auto && 'opacity-50')}>
          <div className="flex items-baseline justify-between gap-3">
            <p className="font-medium">Sensitivity</p>
            <span className="text-xs tabular-nums">{saved.auto ? 'Off while auto-adjust is on' : sensitivity}</span>
          </div>
          <input
            type="range"
            min={0}
            max={100}
            value={sensitivity}
            disabled={!data || saved.auto}
            aria-label="Sound Waves sensitivity"
            onChange={(e) => {
              const v = Number(e.target.value);
              setMoving(v);
              if (timer.current) clearTimeout(timer.current);
              timer.current = setTimeout(() => save.mutate({ ...saved, sensitivity: v }), 250);
            }}
            className="mt-2 h-1.5 w-full cursor-pointer accent-fuchsia-500 disabled:cursor-default"
          />
          <div className="mt-1 flex justify-between gap-3 text-xs text-stone-500 dark:text-stone-400">
            <span>Only loud music moves the lights fully</span>
            <span className="text-right">Soft music does too</span>
          </div>
        </div>
      </div>
    </Card>
  );
}
