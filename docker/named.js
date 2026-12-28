// Checksums of the files that install scripts name, so that two results can be compared.
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

function checksum(file) {
  const hash = createHash('sha256');
  const part = Buffer.alloc(1 << 20);
  const open = fs.openSync(file, 'r');
  try {
    for (let size; (size = fs.readSync(open, part)) > 0; ) hash.update(part.subarray(0, size));
  } finally {
    fs.closeSync(open);
  }
  return hash.digest('hex');
}

// Only the package's own files, as in `node install.js`. What those load in turn is not followed.
function namedFiles(folder, scripts, builds) {
  const root = fs.realpathSync(folder);
  const files = Object.create(null); // a file can have any name
  const words = Object.values(scripts).flatMap((script) => script.split(/[\s"'`;&|()<>=]+/)).filter(Boolean);
  if (builds) words.push('binding.gyp');
  for (const word of new Set(words)) {
    // Node also finds a file without its ending, and the index of a folder.
    for (const end of ['', '.js', '.cjs', '.mjs', '/index.js']) {
      try {
        const file = fs.realpathSync(path.join(root, word + end));
        const inside = path.relative(root, file);
        if (!inside || inside.startsWith('../') || path.isAbsolute(inside)) continue;
        if (!fs.statSync(file).isFile()) continue;
        files[inside] = checksum(file);
        break;
      } catch {} // not a file, which most words are not
    }
  }
  return files;
}

module.exports = { namedFiles };
