// A fake internet: every name resolves here, and every request is recorded.
const dgram = require('node:dgram');
const http = require('node:http');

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

const server = http.createServer((request, response) => {
  const chunks = [];
  request.on('data', (chunk) => chunks.push(chunk));
  request.on('end', () => {
    const host = (request.headers.host || '').replace(/:\d+$/, '').toLowerCase();
    // A secret can travel in the address or a header, so keep the whole request.
    const head = [`${request.method} ${request.url}`];
    for (let i = 0; i < request.rawHeaders.length; i += 2) {
      head.push(`${request.rawHeaders[i]}: ${request.rawHeaders[i + 1]}`);
    }
    const whole = Buffer.concat([Buffer.from(head.join('\n') + '\n\n'), ...chunks]);
    emit({ kind: 'http', host, request_b64: whole.toString('base64') });
    response.end('ok');
  });
});

dns.bind(53, () => server.listen(80, () => emit({ kind: 'ready' })));
