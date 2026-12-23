// Fetches public files that an install asked for. The addresses were chosen by
// the code under test, so private networks are off limits and nothing is sent.
const dns = require('node:dns');
const fs = require('node:fs');
const https = require('node:https');
const net = require('node:net');
const { pipeline } = require('node:stream/promises');
const { Transform } = require('node:stream');

const MAX_BYTES = 600 * 1024 * 1024;
const KEPT = ['content-type', 'location', 'etag', 'last-modified', 'content-disposition'];

const blocked = new net.BlockList();
for (const [address, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3],
]) blocked.addSubnet(address, bits, 'ipv4');

// Only IPv4 is used, so an IPv6 address can never smuggle a private one.
const isPublic = (address) => net.isIPv4(address) && !blocked.check(address, 'ipv4');
function lookup(host, _options, done) {
  dns.lookup(host, { family: 4, all: true }, (error, found = []) => {
    const allowed = found.filter(({ address }) => isPublic(address));
    if (error || allowed.length === 0) return done(error || new Error('not a public address'));
    if (_options.all) done(null, allowed);
    else done(null, allowed[0].address, 4);
  });
}

async function save(address, file) {
  const url = new URL(address);
  const literal = net.isIP(url.hostname.replace(/^\[|\]$/g, ''));
  if (url.protocol !== 'https:' || url.port || url.username || (literal && !isPublic(url.hostname))) {
    throw new Error('not allowed');
  }
  const response = await new Promise((resolve, reject) => {
    https.get(url, { lookup, headers: { 'accept-encoding': 'identity', 'user-agent': 'node' }, timeout: 30_000 }, resolve)
      .on('error', reject)
      .on('timeout', function () { this.destroy(new Error('too slow')); });
  });
  let size = 0;
  const limit = new Transform({
    transform(chunk, _encoding, done) {
      size += chunk.length;
      done(size > MAX_BYTES ? new Error('too large') : null, chunk);
    },
  });
  await pipeline(response, limit, fs.createWriteStream(`/out/${file}`));
  const headers = Object.fromEntries(KEPT.filter((name) => response.headers[name]).map((name) => [name, response.headers[name]]));
  return { status: response.statusCode, headers, file };
}

(async () => {
  const index = {};
  for (const [n, address] of JSON.parse(fs.readFileSync('/input/urls.json', 'utf8')).entries()) {
    try {
      index[address] = await save(address, `file-${n}`);
    } catch (error) {
      console.error(`${address}: ${error.message}`);
    }
  }
  fs.writeFileSync('/out/index.json', JSON.stringify(index));
})();
