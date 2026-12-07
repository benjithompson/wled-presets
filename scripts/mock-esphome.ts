// A fake ESPHome light that takes DDP (like a KAUF bulb), for local development and tests.
// Usage: node scripts/mock-esphome.ts [port=9201]
import dgram from 'node:dgram';
import http from 'node:http';

/** KAUF's "Effect" select: "WLED / DDP" has the bulb take DDP packets. */
const OPTIONS = ['None', 'WLED / DDP', 'Rainbow'];
const DDP = 'WLED / DDP';

/**
 * `naming`: how the web server names entities in its paths and events: 'object-id'
 * (/light/kauf_bulb, events "light-kauf_bulb") or 'name' (/light/Kauf Bulb, events
 * "light/Kauf Bulb"), as ESPHome versions do. `select`: whether it has KAUF's Effect select
 * (false: a plain ESPHome light that always takes DDP). The DDP port is the HTTP port's number
 * (UDP), so several can run; the event stream says it (`ddp_port`, not in real ESPHome).
 */
export function startMockEsphome(port: number, { name = 'Kauf Bulb', naming = 'object-id', select = true, slowMs = 0, selectInEvents = true }: { name?: string; naming?: 'object-id' | 'name'; select?: boolean; slowMs?: number; selectInEvents?: boolean } = {}) {
  const light = { on: true, bri: 200, rgb: [255, 180, 100] as [number, number, number] };
  const effect = { value: 'None' };
  // `last`: what the bulb shows of the last frame, as KAUF's does: with its light on, scaled so
  // the brightest channel is the light's brightness; with it off, as it came (raw).
  const ddp = { packets: 0, shown: 0, last: [0, 0, 0] as [number, number, number], raw: false, frames: [] as [number, number, number][] };
  const requests: { method: string; url: string }[] = [];
  /** Paths whose next POST fails (500), once each: a bulb that drops a request. */
  const failNext: string[] = [];
  const lightId = naming === 'name' ? `light/${name}` : 'light-kauf_bulb';
  const selectId = naming === 'name' ? 'select/Effect' : 'select-effect';
  const lightPath = naming === 'name' ? `/light/${encodeURIComponent(name)}` : '/light/kauf_bulb';
  const selectPath = naming === 'name' ? '/select/Effect' : '/select/effect';

  const lightJson = () => ({
    id: lightId,
    name: naming === 'name' ? name : '',
    state: light.on ? 'ON' : 'OFF',
    brightness: light.bri,
    color: { r: light.rgb[0], g: light.rgb[1], b: light.rgb[2] },
    color_mode: 'rgb',
    effect: 'None'
  });
  const selectJson = () => ({ id: selectId, name: 'Effect', value: effect.value, state: effect.value, option: OPTIONS });

  const udp = dgram.createSocket('udp4');
  udp.on('message', (msg) => {
    ddp.packets++;
    // KAUF: a DDP packet at data offset 0 with at least one RGB; only in its DDP mode.
    if (msg.length < 13 || msg.readUInt32BE(4) !== 0 || (select && effect.value !== DDP)) return;
    ddp.shown++;
    const rgb: [number, number, number] = [msg[10], msg[11], msg[12]];
    const max = Math.max(...rgb);
    ddp.raw = !light.on || max === 0;
    ddp.last = ddp.raw ? rgb : (rgb.map((v) => Math.round((v * light.bri) / max)) as [number, number, number]);
    ddp.frames.push(ddp.last);
  });

  // `slowMs`: each POST is answered (and takes effect) this late, as a busy bulb's.
  const server = http.createServer((req, res) => (slowMs && req.method === 'POST' ? setTimeout(() => handle(req, res), slowMs) : handle(req, res)));
  const handle = (req: http.IncomingMessage, res: http.ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://x');
    requests.push({ method: req.method ?? 'GET', url: req.url ?? '' });
    const fail = req.method === 'POST' ? failNext.indexOf(url.pathname) : -1;
    if (fail >= 0) {
      failNext.splice(fail, 1);
      res.writeHead(500);
      return res.end();
    }
    const json = (code: number, body: unknown) => {
      res.writeHead(code, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    if (url.pathname === '/events') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
      res.write(`event: ping\ndata: ${JSON.stringify({ title: name, comment: '', ota: true, ddp_port: ddpPort })}\n\n`);
      res.write(`event: state\ndata: ${JSON.stringify({ id: 'sensor-wifi_signal', value: -60, state: '-60 dBm' })}\n\n`);
      res.write(`event: state\ndata: ${JSON.stringify(lightJson())}\n\n`);
      // `selectInEvents: false`: a busy bulb's stream that has not said it yet.
      if (select && selectInEvents) res.write(`event: state\ndata: ${JSON.stringify(selectJson())}\n\n`);
      // Stays open, as ESPHome's does, until the client goes.
      return;
    }
    if (decodeURIComponent(url.pathname) === decodeURIComponent(lightPath) && req.method === 'GET') return json(200, lightJson());
    if (decodeURIComponent(url.pathname) === `${decodeURIComponent(lightPath)}/turn_on` && req.method === 'POST') {
      light.on = true;
      const n = (k: string) => (url.searchParams.has(k) ? Math.max(0, Math.min(255, Number(url.searchParams.get(k)))) : null);
      const bri = n('brightness');
      if (bri) light.bri = bri;
      const [r, g, b] = [n('r'), n('g'), n('b')];
      if (r != null && g != null && b != null) light.rgb = [r, g, b];
      res.writeHead(200);
      return res.end();
    }
    if (decodeURIComponent(url.pathname) === `${decodeURIComponent(lightPath)}/turn_off` && req.method === 'POST') {
      light.on = false;
      res.writeHead(200);
      return res.end();
    }
    if (select && decodeURIComponent(url.pathname) === selectPath && req.method === 'GET') return json(200, selectJson());
    if (select && url.pathname === `${selectPath}/set` && req.method === 'POST') {
      const option = url.searchParams.get('option') ?? '';
      if (!OPTIONS.includes(option)) return json(400, { error: 'unknown option' });
      effect.value = option;
      res.writeHead(200);
      return res.end();
    }
    res.writeHead(404);
    res.end('Not Found');
  };

  let ddpPort = 0;
  return new Promise<{ port: number; ddpPort: number; light: typeof light; effect: typeof effect; ddp: typeof ddp; requests: typeof requests; failNext: string[]; close: () => Promise<void> }>((resolve) => {
    server.listen(port, '127.0.0.1', () => {
      const actual = (server.address() as { port: number }).port;
      udp.bind(actual, '127.0.0.1', () => {
        ddpPort = actual;
        resolve({
          port: actual,
          ddpPort,
          light,
          effect,
          ddp,
          requests,
          failNext,
          close: () =>
            new Promise<void>((done) => {
              udp.close();
              server.closeAllConnections();
              server.close(() => done());
            })
        });
      });
    });
  });
}

if (import.meta.main) {
  const port = Number(process.argv[2]) || 9201;
  const m = await startMockEsphome(port);
  console.log(`Mock ESPHome light (KAUF bulb) on 127.0.0.1:${m.port}, DDP on UDP ${m.ddpPort}. Add it as "ESPHome light with DDP".`);
}
