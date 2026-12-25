// Fetches public files that an install asked for. The addresses were chosen by the
// code under test, so private networks are off limits. The address itself still
// reaches a real server, and could carry anything the code could read.
const crypto = require('node:crypto');
const dns = require('node:dns');
const fs = require('node:fs');
const https = require('node:https');
const net = require('node:net');
const { pipeline } = require('node:stream/promises');
const { Readable, Transform, Writable } = require('node:stream');

const MAX_BYTES = 600 * 1024 * 1024;
const MAX_TOTAL = 2 * 1024 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const KEPT = ['content-type', 'content-encoding', 'location', 'etag', 'last-modified', 'content-disposition'];

const blocked = new net.BlockList();
for (const [address, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3],
]) blocked.addSubnet(address, bits, 'ipv4');

// Only IPv4 is used, so an IPv6 address can never smuggle a private one.
const isPublic = (address) => net.isIPv4(address) && !blocked.check(address, 'ipv4');
function lookup(host, options, done) {
  dns.lookup(host, { family: 4, all: true }, (error, found = []) => {
    const allowed = found.filter(({ address }) => isPublic(address));
    if (error || allowed.length === 0) return done(error || new Error('not a public address'));
    if (options.all) done(null, allowed);
    else done(null, allowed[0].address, 4);
  });
}

function allowed(address) {
  const url = new URL(address);
  const literal = net.isIP(url.hostname.replace(/^\[|\]$/g, ''));
  const plain = url.protocol === 'https:' && !url.port && !url.username && !url.password;
  return plain && (!literal || isPublic(url.hostname)) ? url : null;
}

let total = 0;
// One fixed request header can be passed on, because GitHub gives a description of a file
// without it and the file itself with it. It is kept after a `#`, which is never sent.
const BINARY = 'application/octet-stream';
const wantsBinary = (address) => address.endsWith(`#${BINARY}`);

function request(address) {
  const url = allowed(address);
  if (!url) throw new Error('not a plain public https address');
  const headers = { 'accept-encoding': 'identity', 'user-agent': 'node', ...(wantsBinary(address) && { accept: BINARY }) };
  return new Promise((resolve, reject) => {
    https.get(url, { lookup, headers, timeout: 30_000 }, resolve)
      .on('error', reject)
      .on('timeout', function () { this.destroy(new Error('too slow')); });
  });
}

// Reads one reply, keeping it only if there is a file to keep it in.
async function read(address, file, get) {
  const response = await get(address);
  const { statusCode: status, headers: sent } = response;
  // An overloaded or rationed server says nothing about what it would normally send.
  if (status >= 500 || status === 429 || (status === 403 && sent['x-ratelimit-remaining'] === '0')) {
    response.destroy();
    throw new Error(`the server answered ${status}`);
  }
  let size = 0;
  const hash = crypto.createHash('sha256');
  const measure = new Transform({
    transform(chunk, _encoding, done) {
      size += chunk.length;
      if (file) total += chunk.length;
      hash.update(chunk);
      done(size > MAX_BYTES || total > MAX_TOTAL ? new Error('too large') : null, chunk);
    },
  });
  const nowhere = new Writable({ write: (_chunk, _encoding, done) => done() });
  await pipeline(response, measure, file ? fs.createWriteStream(`/files/${file}`) : nowhere);
  const headers = Object.fromEntries(KEPT.filter((name) => sent[name]).map((name) => [name, sent[name]]));
  return { status, headers, digest: hash.digest('hex') };
}

// Follows redirects at once, because the address that one leads to may soon expire.
async function follow(address, hosts, get, fileFor) {
  const steps = [];
  for (let at = address; steps.length <= MAX_REDIRECTS;) {
    const file = fileFor(at);
    const reply = await read(at, file, get);
    steps.push({ address: at, file, ...reply });
    const next = reply.status >= 300 && reply.status < 400 && reply.headers.location && new URL(reply.headers.location, at);
    if (!next || !allowed(next.href) || (hosts.length > 0 && !hosts.includes(next.hostname))) break;
    next.hash = wantsBinary(at) ? BINARY : '';
    at = next.href;
  }
  return steps;
}

// What a chain of redirects came to. The query of a redirect is often a signature that
// is new each time, so what it leads to is compared instead.
function outcome(steps) {
  const { status, digest, headers, address } = steps.at(-1);
  const place = (link) => { const url = new URL(link, address); return url.origin + url.pathname; };
  return JSON.stringify(headers.location ? [status, place(headers.location)] : [status, digest]);
}

/** Fetches each address, then asks for all of them again to see whether the answer changed. */
async function collect(urls, hosts, get) {
  const index = {};
  const failed = {};
  const changed = [];
  const chains = new Map();
  let n = 0;
  for (const address of urls) {
    const files = [];
    try {
      const steps = await follow(address, hosts, get, () => files[files.push(`file-${n++}`) - 1]);
      for (const { address: at, status, headers, file } of steps) index[at] ??= { status, headers, file };
      chains.set(address, outcome(steps));
    } catch (error) {
      failed[address] = error.message;
      for (const file of files) fs.rmSync(`/files/${file}`, { force: true });
    }
  }
  for (const [address, first] of chains) {
    const again = await follow(address, hosts, get, () => null).then(outcome, () => null);
    if (again !== first) changed.push(address);
  }
  return { index, failed, changed };
}

// Stands in for real servers in the planted cases, whose container has no network. An
// address with several bodies gives the next one each time it is asked.
function planted(servers) {
  const asked = new Map();
  return async (address) => {
    const reply = allowed(address) && servers[address];
    if (!reply) throw new Error('no such planted address');
    const n = asked.get(address) ?? 0;
    asked.set(address, n + 1);
    const bodies = reply.bodies ?? [''];
    const body = Readable.from([Buffer.from(bodies[n % bodies.length])]);
    return Object.assign(body, { statusCode: reply.status ?? 200, headers: reply.headers ?? {} });
  };
}

async function main() {
  const { urls, hosts, servers } = JSON.parse(fs.readFileSync('/input/wanted.json', 'utf8'));
  fs.writeFileSync('/files/result.json', JSON.stringify(await collect(urls, hosts, servers ? planted(servers) : request)));
}

module.exports = { allowed, isPublic, collect, planted };
if (require.main === module) main();
