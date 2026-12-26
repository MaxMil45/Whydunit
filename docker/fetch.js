// Downloads a project's packages without running their code, then lists the
// packages that would run code during an install.
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { readGitDependencies, readPrepareScripts } = require('/opt/whydunit/prepare.js');

const NPM = '/usr/local/lib/node_modules/npm/bin/npm-cli.js';
for (const file of ['package.json', 'package-lock.json']) fs.copyFileSync(`/input/${file}`, `/work/${file}`);
const result = spawnSync(
  process.execPath,
  ['--require', '/opt/whydunit/no-git-prepare.js', NPM, 'ci', '--ignore-scripts', '--no-fund', '--no-audit'],
  {
    cwd: '/work',
    env: {
      ...process.env,
      npm_config_ignore_scripts: 'true',
      GIT_TERMINAL_PROMPT: '0',
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_COUNT: '1',
      GIT_CONFIG_KEY_0: 'core.hooksPath',
      GIT_CONFIG_VALUE_0: '/dev/null',
    },
    stdio: ['ignore', 2, 2], // stdout is reserved for the list
  },
);
if (result.status !== 0) process.exit(1);
fs.rmSync('/home/node/.npm', { recursive: true, force: true });

function findMissingDevDependencies(location, devDeps) {
  if (!devDeps || typeof devDeps !== 'object' || Array.isArray(devDeps)) return [];
  const missing = [];
  for (const name of Object.keys(devDeps).sort()) {
    let dir = path.join('/work/node_modules', location);
    let found = false;
    while (dir.startsWith('/work/node_modules')) {
      if (fs.existsSync(path.join(dir, 'node_modules', name))) {
        found = true;
        break;
      }
      const marker = `${path.sep}node_modules${path.sep}`;
      const idx = dir.lastIndexOf(marker);
      if (idx === -1) break;
      dir = dir.slice(0, idx);
    }
    if (!found && fs.existsSync(path.join('/work/node_modules', name))) found = true;
    if (!found) missing.push(name);
  }
  return missing;
}

const gitDeps = readGitDependencies('/work');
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
      const prepScripts = gitDeps.has(location) ? readPrepareScripts(contents) : {};
      const hasPrepare = Object.keys(prepScripts).length > 0;
      if (scripts.preinstall || scripts.install || scripts.postinstall || builds || hasPrepare) {
        const wanted = ['preinstall', 'install', 'postinstall'].filter((name) => typeof scripts[name] === 'string' && scripts[name]);
        const kept = Object.fromEntries(wanted.map((name) => [name, scripts[name]]));
        // npm fills this in when there is something to compile and no script for it.
        if (builds && !kept.preinstall && !kept.install) kept.install = 'node-gyp rebuild';
        Object.assign(kept, prepScripts);
        const item = { location, name: text(contents.name, location), version: text(contents.version, '?'), scripts: kept };
        if (hasPrepare) {
          const missing = findMissingDevDependencies(location, contents.devDependencies);
          if (missing.length > 0) item.missing_dev_dependencies = missing;
        }
        found.push(item);
      }
    }
    scan(path.join(folder, 'node_modules'), `${location}/node_modules/`);
  }
}
scan('/work/node_modules', '');
process.stdout.write(JSON.stringify(found));
