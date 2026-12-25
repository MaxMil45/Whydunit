// Downloads a project's packages without running their code, then lists the
// packages that would run code during an install.
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

for (const file of ['package.json', 'package-lock.json']) fs.copyFileSync(`/input/${file}`, `/work/${file}`);
const result = spawnSync('npm', ['ci', '--ignore-scripts', '--no-fund', '--no-audit'], {
  cwd: '/work',
  stdio: ['ignore', 2, 2], // stdout is reserved for the list
});
if (result.status !== 0) process.exit(1);
fs.rmSync('/home/node/.npm', { recursive: true, force: true });

const text = (value, otherwise) => (typeof value === 'string' && value ? value : otherwise);
const found = [];
function scan(modules, prefix) {
  if (!fs.existsSync(modules)) return;
  for (const entry of fs.readdirSync(modules, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const folder = path.join(modules, entry.name);
    const location = prefix + entry.name;
    if (entry.name.startsWith('@')) {
      scan(folder, `${location}/`);
      continue;
    }
    const manifest = path.join(folder, 'package.json');
    if (fs.existsSync(manifest)) {
      // Published packages can hold anything here, including null.
      const contents = JSON.parse(fs.readFileSync(manifest, 'utf8').replace(/^\uFEFF/, '')) ?? {};
      const scripts = contents.scripts ?? {};
      const builds = contents.gypfile !== false && fs.existsSync(path.join(folder, 'binding.gyp'));
      if (scripts.preinstall || scripts.install || scripts.postinstall || builds) {
        const wanted = ['preinstall', 'install', 'postinstall'].filter((name) => typeof scripts[name] === 'string' && scripts[name]);
        const kept = Object.fromEntries(wanted.map((name) => [name, scripts[name]]));
        // npm fills this in when there is something to compile and no script for it.
        if (builds && !kept.preinstall && !kept.install) kept.install = 'node-gyp rebuild';
        found.push({ location, name: text(contents.name, location), version: text(contents.version, '?'), scripts: kept });
      }
    }
    scan(path.join(folder, 'node_modules'), `${location}/node_modules/`);
  }
}
scan('/work/node_modules', '');
process.stdout.write(JSON.stringify(found));
