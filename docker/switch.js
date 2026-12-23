// Loaded into npm before it starts, to leave out the scripts of chosen packages.
// No file is edited: a package could read a neighbour's edited package.json, see that
// it was switched off, and act only when it was on, so that both looked guilty.
const { readFileSync } = require('node:fs');

// The list arrives on stdin, because arguments and variables can be read by any script.
const skipped = new Set(JSON.parse(readFileSync(0, 'utf8')));
const file = require.resolve('/usr/local/lib/node_modules/npm/node_modules/@npmcli/run-script');
const run = require(file);
require.cache[file].exports = Object.assign(async (options) => {
  if (skipped.has(options.path)) return { args: [], code: 0, signal: null, stdout: '', stderr: '' };
  // Scripts run from `npm rebuild` here, but should see what a real install shows them.
  return run({ ...options, env: { ...options.env, npm_command: 'install' } });
}, run);
