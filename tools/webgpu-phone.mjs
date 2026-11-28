/**
 * webgpu-phone.mjs — run a WebGPU page in the Chrome already on the phone.
 *
 * WebGPU exists only in a browser, and Node cannot reach the phone's GPU. So the
 * phone's own Chrome runs the page and this drives it over the DevTools
 * protocol, the same way tools/webgpu-run.mjs drives a desktop Chrome. The
 * difference is where the browser is: it is already running on the device, and
 * the transport is two adb bridges (see webgpu/run-phone.sh):
 *
 *   adb reverse tcp:8092 tcp:8092    phone's localhost:8092 -> this machine's
 *   adb forward tcp:9222 localabstract:chrome_devtools_remote
 *                                    this machine's localhost:9222 -> the phone
 *
 * That keeps the page served from the repo (so the kernels are the committed
 * ones, not a copy), and keeps the phone off the network: both ends speak to
 * localhost only. The page is expected to set window.__result, as the desktop
 * harness does.
 *
 *   node tools/webgpu-phone.mjs URL [EXPRESSION] [--timeout=600] [--cdp=URL]
 */
const [url, exprArg, ...rest] = process.argv.slice(2);
if (!url) {
  console.error('usage: node tools/webgpu-phone.mjs URL [EXPRESSION] [--timeout=600] [--cdp=http://127.0.0.1:9222]');
  process.exit(2);
}
const expr = exprArg && !exprArg.startsWith('--') ? exprArg : 'window.__result';
let timeout = 600;
let cdp = 'http://127.0.0.1:9222';
for (const a of rest) {
  if (a.startsWith('--timeout=')) timeout = Number(a.slice(10));
  else if (a.startsWith('--cdp=')) cdp = a.slice(6);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let targets;
for (let i = 0; i < 50; i++) {
  try {
    targets = await (await fetch(`${cdp}/json/list`)).json();
    break;
  } catch {
    await sleep(200);
  }
}
if (!targets?.length) {
  console.error(`no DevTools target at ${cdp} - is the forward up and Chrome running?`);
  process.exit(2);
}

/* Prefer the harness tab when one is already open, so a rerun measures the page
 * instead of leaving a dozen of them behind. Otherwise take any tab and
 * navigate it: the phone's Chrome has a user's tabs in it, and opening yet
 * another one is the ruder option. */
const page =
  targets.find((t) => t.type === 'page' && t.url.includes('/webgpu/')) ??
  targets.find((t) => t.type === 'page');
if (!page?.webSocketDebuggerUrl) {
  console.error('no page target with a debugger URL');
  process.exit(2);
}

const sock = new WebSocket(page.webSocketDebuggerUrl);
await new Promise((r) => sock.addEventListener('open', r, { once: true }));
let id = 0;
const pend = new Map();
sock.addEventListener('message', (ev) => {
  const m = JSON.parse(ev.data);
  const p = pend.get(m.id);
  if (p) {
    pend.delete(m.id);
    m.error ? p.rej(new Error(JSON.stringify(m.error))) : p.res(m.result);
  }
  if (m.method === 'Runtime.consoleAPICalled') {
    console.error('[console]', m.params.args.map((a) => a.value ?? a.description).join(' '));
  }
  if (m.method === 'Runtime.exceptionThrown') {
    console.error('[exception]', m.params.exceptionDetails.text,
                  m.params.exceptionDetails.exception?.description ?? '');
  }
});
const send = (method, params = {}) =>
  new Promise((res, rej) => { const i = ++id; pend.set(i, { res, rej }); sock.send(JSON.stringify({ id: i, method, params })); });

await send('Page.enable');
await send('Runtime.enable');
await send('Log.enable');
await send('Page.navigate', { url });

/* WebGPU adapter init plus a self-check takes seconds on a phone; a full
 * measurement can take minutes on a Mali part. --timeout is the guard. */
const deadline = Date.now() + timeout * 1000;
while (Date.now() < deadline) {
  const r = await send('Runtime.evaluate', {
    expression: `(typeof ${expr} !== 'undefined') ? ${expr} : undefined`,
    returnByValue: true,
    awaitPromise: true,
  });
  if (r.result?.value !== undefined) {
    console.log(JSON.stringify(r.result.value, null, 2));
    sock.close();
    process.exit(0);
  }
  await sleep(250);
}
console.error(`timed out waiting for ${expr} after ${timeout}s`);
sock.close();
process.exit(1);
