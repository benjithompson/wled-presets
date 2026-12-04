// An event stream that never piles up. Writing to a page that stopped reading (a phone gone to
// sleep, or someone holding streams open on purpose) would keep every message in memory, ten LED
// frames a second, for as long as the connection stays open. Here a page that falls behind
// misses messages (the next one brings it up to date), and one that stays behind is cut off.
import type { Context } from 'hono';
import type { SSEMessage, SSEStreamingApi } from 'hono/streaming';

/** Messages written but not yet taken by the page, past which more are left out. */
export const BEHIND_MESSAGES = 4;
/** How long a page may stay that far behind before its stream is closed. */
export const BEHIND_MS = 30_000;

/**
 * A writer for `stream`: it returns false when it left the message out (the page is behind).
 * `c` is the request, to close its connection when the stream is cut off.
 */
export function steadyWriter(stream: SSEStreamingApi, c?: Context, { behind = BEHIND_MESSAGES, behindMs = BEHIND_MS, now = Date.now } = {}) {
  let pending = 0;
  let behindSince: number | null = null;
  return (msg: SSEMessage): boolean => {
    if (stream.aborted || stream.closed) return false;
    if (pending >= behind) {
      behindSince ??= now();
      if (now() - behindSince > behindMs) cutOff(stream, c);
      return false;
    }
    behindSince = null;
    pending++;
    void stream
      .writeSSE(msg)
      .catch(() => {})
      .finally(() => pending--);
    return true;
  };
}

/** Ends a stream and its connection, so nothing more waits for a page that does not read. */
function cutOff(stream: SSEStreamingApi, c?: Context) {
  stream.abort();
  const socket = (c?.env as { incoming?: { socket?: { destroy(): void } } } | undefined)?.incoming?.socket;
  socket?.destroy();
}
