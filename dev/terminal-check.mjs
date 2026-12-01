// Opens a terminal in a pod the way the console does and reports, as one line
// of JSON, what happened. Used by try-observe.sh.
//
// Usage: node dev/terminal-check.mjs BASE_URL TOKEN PROJECT POD [leave]
//   leave: start a background program and go away without ending the shell.
const [base, token, project, pod, mode] = process.argv.slice(2);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const report = { opened: false };
const finish = () => { console.log(JSON.stringify(report)); process.exit(0); };
setTimeout(() => { report.timed_out = true; finish(); }, 40000);

const asked = await fetch(`${base}/v1/projects/${project}/pods/${pod}/terminal`, { method: 'POST', headers: { Authorization: `Bearer ${token}` } });
report.ticket_status = asked.status;
if (asked.status !== 200) finish();
const ticket = (await asked.json()).terminal;
const address = `${base.replace(/^http/, 'ws')}/v1/terminals/${ticket}`;

const socket = new WebSocket(`${address}?cols=100&rows=30`);
socket.binaryType = 'arraybuffer';
let printed = '';
socket.onmessage = (event) => {
  if (typeof event.data === 'string') Object.assign(report, JSON.parse(event.data));
  else printed += Buffer.from(event.data).toString();
};
socket.onclose = () => { report.closed = true; };
await new Promise((resolve) => { socket.onopen = resolve; socket.onerror = resolve; });
// Waits until the shell has printed TEXT; what was typed is echoed, so the
// text to wait for is always something only the command's output contains.
const until = async (text) => { for (let i = 0; i < 100 && !printed.includes(text); i++) await sleep(100); return printed.includes(text); };
const type = (text) => socket.send(new TextEncoder().encode(text));

type('test -t 0 && echo tty-$((40+2)); echo size-$(stty size | tr " " x)\n');
report.opened = await until('tty-42');
report.size = (printed.match(/size-(\d+x\d+)/) || [])[1];
socket.send(JSON.stringify({ resize: [132, 43] }));
await sleep(300);
type('echo now-$(stty size | tr " " x)\n');
await until('now-4');
report.resized = (printed.match(/now-(\d+x\d+)/) || [])[1];
type('sleep 300\n');
await sleep(700);
type('\x03');
type('echo interrupted-$?\n');
await until('interrupted-1');
report.interrupt = Number((printed.match(/interrupted-(\d+)/) || [])[1]);

// The ticket was used up by the first connection.
report.second_use = await new Promise((resolve) => {
  const again = new WebSocket(address);
  again.onopen = () => resolve('accepted');
  again.onerror = () => resolve('refused');
});

if (mode === 'leave') {
  type('sleep 4242 &\n');
  await sleep(700);
  socket.close();
  await sleep(300);
  finish();
}
type('exit 5\n');
for (let i = 0; i < 50 && !report.closed; i++) await sleep(100);
finish();
