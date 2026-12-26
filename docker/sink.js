// A fake internet: every name resolves here, and every request is recorded.
const dgram = require('node:dgram');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const path = require('node:path');
const tls = require('node:tls');
const { execFileSync } = require('node:child_process');

const CA = '/opt/whydunit/ca';
const MAX_BODY = 16 * 1024 * 1024;
const MAX_CERTIFICATES = 500;
// Traffic to every port without a server of its own is moved here. It is outside the range
// that Linux gives to outgoing connections.
const OTHER_PORT = 64999;
const MAX_OPENING = 64 * 1024;
// A client that is waiting for a server to speak first would otherwise hold up the install.
const SILENCE = 5000;

const emit = (event) => process.stdout.write(JSON.stringify(event) + '\n');
const A_RECORD = 1;

// Each name gets an address of its own. A client can claim any name it likes in a
// request, but the address it connected to shows which name it really looked up.
const addresses = new Map();
const names = new Map([['127.0.0.1', 'localhost'], ['::1', 'localhost']]);
function addressOf(host) {
  if (!addresses.has(host)) {
    const n = (addresses.size % 0xfffffe) + 0x010000;
    const address = `127.${(n >> 16) & 255}.${(n >> 8) & 255}.${n & 255}`;
    addresses.set(host, address);
    names.set(address, host);
  }
  return addresses.get(host);
}

const dns = dgram.createSocket('udp4');
dns.on('message', (query, peer) => {
  const labels = [];
  let at = 12;
  while (at < query.length && query[at] !== 0) {
    labels.push(query.toString('latin1', at + 1, at + 1 + query[at]));
    at += query[at] + 1;
  }
  // Anything can be sent to this port, not only a question about a name.
  if (at + 5 > query.length || labels.length === 0) return emit({ kind: 'unread' });
  const host = labels.join('.').toLowerCase();
  const answer = query.readUInt16BE(at + 1) === A_RECORD;
  emit({ kind: 'dns', host });

  const header = Buffer.from([query[0], query[1], 0x81, 0x80, 0, 1, 0, answer ? 1 : 0, 0, 0, 0, 0]);
  const parts = [header, query.subarray(12, at + 5)];
  if (answer) parts.push(Buffer.from([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, ...addressOf(host).split('.').map(Number)]));
  dns.send(Buffer.concat(parts), peer.port, peer.address);
});

// Real files fetched earlier, as `<batch>/result.json` beside the files themselves.
const downloads = new Map();
for (const batch of fs.existsSync('/downloads') ? fs.readdirSync('/downloads') : []) {
  const { index } = JSON.parse(fs.readFileSync(`/downloads/${batch}/result.json`, 'utf8'));
  for (const [url, saved] of Object.entries(index)) downloads.set(url, { ...saved, file: `/downloads/${batch}/${saved.file}` });
}

function answer(request, response, saved) {
  if (!saved) return response.end('ok');
  response.writeHead(saved.status, { ...saved.headers, 'content-length': fs.statSync(saved.file).size });
  if (request.method === 'HEAD') return response.end();
  fs.createReadStream(saved.file).pipe(response);
}

function record(request, response) {
  const chunks = [];
  let size = 0;
  let ended = false;
  request.socket.asked = true;
  request.on('data', (chunk) => {
    size += chunk.length;
    if (size <= MAX_BODY) chunks.push(chunk);
  });
  request.on('close', () => ended || emit({ kind: 'unread' }));
  request.on('end', () => {
    ended = true;
    if (size > MAX_BODY) emit({ kind: 'unread' });
    const address = (request.socket.localAddress || '').replace(/^::ffff:/, '');
    // An address that no lookup gave out stays an address, whatever name the request claims.
    const host = names.get(address) || address;
    // A secret can travel in the address or a header, so keep the whole request.
    const head = [`${request.method} ${request.url}`];
    for (let i = 0; i < request.rawHeaders.length; i += 2) {
      head.push(`${request.rawHeaders[i]}: ${request.rawHeaders[i + 1]}`);
    }
    const whole = Buffer.concat([Buffer.from(head.join('\n') + '\n\n'), ...chunks]);
    // Only an ordinary path can be downloaded later: `//other.test/` would name another host.
    const ordinary = /^\/(?!\/)[^#]*$/.test(request.url);
    // The one header that decides what a server sends, kept where it is never sent on.
    const format = request.headers.accept === 'application/octet-stream' ? '#application/octet-stream' : '';
    // An address on another port is left out: without its port it would name something else.
    const url = ordinary && request.socket.localPort !== OTHER_PORT ? `${request.socket.encrypted ? 'https' : 'http'}://${host}${request.url}${format}` : '';
    const saved = ['GET', 'HEAD'].includes(request.method) ? downloads.get(url) : undefined;
    // Say when a reply was only a stand-in, because the real one could have led to more.
    emit({ kind: 'http', host, method: request.method, url, replayed: Boolean(saved), request_b64: whole.toString('base64') });
    answer(request, response, saved);
  });
}

// Issues a certificate for any name, signed by the authority the image trusts.
const KEY = fs.readFileSync(`${CA}/leaf.key`);
let serial = Date.now();
function certificateFor(host) {
  const folder = fs.mkdtempSync('/tmp/cert-');
  const file = path.join(folder, 'leaf');
  fs.writeFileSync(`${file}.ext`, `subjectAltName=DNS:${host}\n`);
  const openssl = (...args) => execFileSync('openssl', args, { stdio: 'ignore' });
  openssl('req', '-new', '-key', `${CA}/leaf.key`, '-subj', '/CN=whydunit', '-out', `${file}.csr`);
  openssl('x509', '-req', '-in', `${file}.csr`, '-CA', `${CA}/ca.pem`, '-CAkey', `${CA}/private/ca.key`,
    '-set_serial', String(serial++), '-days', '30', '-extfile', `${file}.ext`, '-out', `${file}.pem`);
  const certificate = fs.readFileSync(`${file}.pem`);
  fs.rmSync(folder, { recursive: true });
  return certificate;
}

const contexts = new Map();
function contextFor(host) {
  if (contexts.size >= MAX_CERTIFICATES) contexts.clear();
  if (!contexts.has(host)) contexts.set(host, tls.createSecureContext({ key: KEY, cert: certificateFor(host) }));
  return contexts.get(host);
}

const unread = (_error, socket) => {
  emit({ kind: 'unread' });
  socket.destroy();
};
// A client that connects and leaves, perhaps refusing the certificate, was not read.
const watch = (socket) => socket.on('close', () => socket.asked || emit({ kind: 'unread' }));
const plain = http.createServer(record).on('connection', watch).on('clientError', unread);
const certificates = {
  // Clients that name no host get a certificate they will refuse, which is recorded.
  key: KEY,
  cert: certificateFor('localhost'),
  SNICallback: (host, done) => {
    if (!/^[a-z0-9._-]+$/i.test(host)) return done(new Error('bad name'));
    try {
      done(null, contextFor(host.toLowerCase()));
    } catch (error) {
      done(error);
    }
  },
};
const secure = https
  .createServer(certificates, record)
  .on('clientError', unread)
  .on('secureConnection', watch)
  .on('tlsClientError', unread);

// Any port can carry anything, so the opening bytes decide how the rest is read.
const inside = tls
  .createServer({ ...certificates, ALPNProtocols: ['http/1.1'], allowHalfOpen: true }, recognise)
  .on('tlsClientError', unread);
function recognise(socket) {
  // A closed socket no longer knows its address.
  const local = (socket.localAddress || '').replace(/^::ffff:/, '');
  const chunks = [];
  let size = 0;
  let done = false;
  const handOver = (server) => {
    done = true;
    socket.off('data', read).off('timeout', giveUp).setTimeout(0);
    // Otherwise a client that refuses the certificate and leaves is never noticed.
    if (server === inside) socket.allowHalfOpen = false;
    socket.pause();
    socket.unshift(Buffer.concat(chunks));
    server.emit('connection', socket);
    if (server === plain) process.nextTick(() => socket.resume());
  };
  const read = (chunk) => {
    const opening = size < MAX_OPENING;
    size += chunk.length;
    if (size <= MAX_BODY) chunks.push(chunk);
    if (!opening) return;
    const start = Buffer.concat(chunks);
    if (start[0] === 0x16 && start[1] === 0x03) return handOver(inside);
    if (/^[A-Z]+ \S+ HTTP\/1\.[01]\r?\n/.test(start.toString('latin1'))) handOver(plain);
  };
  // Raw bytes are kept as they are. Unless the client finished by itself, it may have had
  // more to say to a server that answered.
  const finish = (complete) => {
    if (done) return;
    done = true;
    if (!complete || size === 0 || size > MAX_BODY) emit({ kind: 'unread' });
    if (size === 0) return;
    const raw = Buffer.concat(chunks).toString('base64');
    emit({ kind: 'http', host: names.get(local) || local, method: '', url: '', replayed: false, request_b64: raw });
  };
  const giveUp = () => {
    finish(false);
    socket.destroy();
  };
  socket.on('error', giveUp).on('close', () => finish(false));
  socket.on('end', () => {
    if (done) return;
    finish(true);
    socket.end();
  });
  socket.setTimeout(SILENCE, giveUp).on('data', read);
}

// These ports are also open to protocols that are not understood here, such as HTTP/3
// and DNS over TCP. Say that something was missed, so that silence is never evidence.
const strayTcp = net.createServer((socket) => unread(null, socket));
const strayUdp = [80, 443, OTHER_PORT].map((port) => dgram.createSocket('udp4').on('message', () => emit({ kind: 'unread' })).bind(port));
const others = net.createServer({ allowHalfOpen: true }, recognise);
const ready = [dns.bind(53), ...strayUdp, plain.listen(80), secure.listen(443), strayTcp.listen(53), others.listen(OTHER_PORT)];

// Moves only traffic for the addresses given to names, and keeps the address, which says
// whose it is. A script's own servers on 127.0.0.1 are left alone.
const RULES = `table ip whydunit {
  chain output {
    type nat hook output priority -100;
    ip daddr 127.1.0.0-127.255.255.255 tcp dport != { 53, 80, 443 } dnat to :${OTHER_PORT}
    ip daddr 127.1.0.0-127.255.255.255 udp dport != { 53, 80, 443 } dnat to :${OTHER_PORT}
  }
}`;
let everyPort = true;
try {
  execFileSync('nft', ['-f', '-'], { input: RULES, stdio: ['pipe', 'ignore', 'inherit'] });
} catch {
  // Without this, contacts on other ports are still noticed, but not what they send.
  everyPort = false;
}
Promise.all(ready.map((server) => new Promise((resolve) => server.once('listening', resolve)))).then(() => emit({ kind: 'ready', every_port: everyPort }));
