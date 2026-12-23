// A fake internet: every name resolves here, and every request is recorded.
const dgram = require('node:dgram');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const path = require('node:path');
const tls = require('node:tls');
const { execFileSync } = require('node:child_process');

const CA = '/opt/whydunit/ca';

const emit = (event) => process.stdout.write(JSON.stringify(event) + '\n');
const A_RECORD = 1;

const dns = dgram.createSocket('udp4');
dns.on('message', (query, peer) => {
  const labels = [];
  let at = 12;
  while (at < query.length && query[at] !== 0) {
    labels.push(query.toString('latin1', at + 1, at + 1 + query[at]));
    at += query[at] + 1;
  }
  if (at + 5 > query.length) return;
  const host = labels.join('.').toLowerCase();
  const answer = query.readUInt16BE(at + 1) === A_RECORD;
  emit({ kind: 'dns', host });

  const header = Buffer.from([query[0], query[1], 0x81, 0x80, 0, 1, 0, answer ? 1 : 0, 0, 0, 0, 0]);
  const parts = [header, query.subarray(12, at + 5)];
  if (answer) parts.push(Buffer.from([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 127, 0, 0, 1]));
  dns.send(Buffer.concat(parts), peer.port, peer.address);
});

// Real files fetched earlier, as `<batch>/index.json` beside the files themselves.
const downloads = new Map();
for (const batch of fs.existsSync('/downloads') ? fs.readdirSync('/downloads') : []) {
  const index = JSON.parse(fs.readFileSync(`/downloads/${batch}/index.json`, 'utf8'));
  for (const [url, saved] of Object.entries(index)) downloads.set(url, { ...saved, file: `/downloads/${batch}/${saved.file}` });
}

function answer(request, response, url) {
  const saved = downloads.get(url);
  if (!saved || !['GET', 'HEAD'].includes(request.method)) return response.end('ok');
  response.writeHead(saved.status, { ...saved.headers, 'content-length': fs.statSync(saved.file).size });
  if (request.method === 'HEAD') return response.end();
  fs.createReadStream(saved.file).pipe(response);
}

function record(request, response) {
  const chunks = [];
  let ended = false;
  request.socket.asked = true;
  request.on('data', (chunk) => chunks.push(chunk));
  request.on('close', () => ended || emit({ kind: 'unread' }));
  request.on('end', () => {
    ended = true;
    const host = (request.headers.host || '').replace(/:\d+$/, '').toLowerCase();
    // A secret can travel in the address or a header, so keep the whole request.
    const head = [`${request.method} ${request.url}`];
    for (let i = 0; i < request.rawHeaders.length; i += 2) {
      head.push(`${request.rawHeaders[i]}: ${request.rawHeaders[i + 1]}`);
    }
    const whole = Buffer.concat([Buffer.from(head.join('\n') + '\n\n'), ...chunks]);
    const url = `${request.socket.encrypted ? 'https' : 'http'}://${host}${request.url}`;
    emit({ kind: 'http', host, method: request.method, url, request_b64: whole.toString('base64') });
    answer(request, response, url);
  });
}

// Issues a certificate for any name, signed by the authority the image trusts.
const KEY = fs.readFileSync(`${CA}/leaf.key`);
let serial = Date.now();
function certificateFor(host) {
  const file = path.join(fs.mkdtempSync('/tmp/cert-'), 'leaf');
  fs.writeFileSync(`${file}.ext`, `subjectAltName=DNS:${host}\n`);
  const openssl = (...args) => execFileSync('openssl', args, { stdio: 'ignore' });
  openssl('req', '-new', '-key', `${CA}/leaf.key`, '-subj', '/CN=whydunit', '-out', `${file}.csr`);
  openssl('x509', '-req', '-in', `${file}.csr`, '-CA', `${CA}/ca.pem`, '-CAkey', `${CA}/private/ca.key`,
    '-set_serial', String(serial++), '-days', '30', '-extfile', `${file}.ext`, '-out', `${file}.pem`);
  return fs.readFileSync(`${file}.pem`);
}

const contexts = new Map();
function contextFor(host) {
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
const secure = https
  .createServer({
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
  }, record)
  .on('clientError', unread)
  .on('secureConnection', watch)
  .on('tlsClientError', unread);

dns.bind(53, () => plain.listen(80, () => secure.listen(443, () => emit({ kind: 'ready' }))));
