// Prepares one experiment inside the container, then runs the traced install, or loads
// packages that are already installed. This runs as root and their code as `node`, so the
// evidence is out of its reach.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { isBuiltin } = require('node:module');

const NPM = '/usr/local/lib/node_modules/npm/bin/npm-cli.js';
const MAX_EVIDENCE = 512 * 1024 * 1024;
const MAX_HASHED = 1024 * 1024;
const LOAD_LIMIT = 10 * 1000;
// No more packages are loaded after this, so that the run ends before it is stopped.
const LOADS_LIMIT = 8 * 60 * 1000;

const config = JSON.parse(fs.readFileSync('/input/run.json', 'utf8'));
// Left in place, this would tell a script which packages are switched off.
fs.rmSync('/input/run.json');
const HOME = `/home/${config.user}`;
if (config.user !== 'node') {
  // A real account, not only variables, because scripts can also ask the system who they are.
  spawnSync('mv', ['/home/node', HOME]);
  for (const file of ['/etc/passwd', '/etc/shadow', '/etc/group', '/etc/gshadow']) {
    const lines = fs.readFileSync(file, 'utf8').split('\n');
    const renamed = lines.map((line) => line.replace(/^node:/, `${config.user}:`).replace(':/home/node:', `:${HOME}:`));
    fs.writeFileSync(file, renamed.join('\n'));
  }
}
// Every program loads this, even one started with an empty environment.
if (config.later) fs.writeFileSync('/etc/ld.so.preload', '/opt/whydunit/clock.so\n');
const { uid, gid } = fs.statSync(HOME);
// A fetched project is already in /work.
if (fs.existsSync('/input/tree')) {
  fs.cpSync('/input/tree', '/work', { recursive: true });
  fs.rmSync('/input/tree', { recursive: true });
  spawnSync('chown', ['-R', `${uid}:${gid}`, '/work']);
}
for (const [file, contents] of Object.entries(config.files)) {
  const folder = path.dirname(file);
  // An install script may have left a link in place of the folder or the file, and root
  // must not write through either.
  if (!fs.lstatSync(folder, { throwIfNoEntry: false })?.isDirectory()) {
    fs.rmSync(folder, { force: true });
    fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
    fs.chownSync(folder, uid, gid);
  }
  if (config.load) fs.rmSync(file, { force: true, recursive: true });
  fs.writeFileSync(file, contents, { mode: 0o600 });
  fs.chownSync(file, uid, gid);
}

// What is on disk before and after settles what changed, however it was done. A trace
// can be misled by a write through a second name, or a rename inside a linked folder.
// System folders are left out because only root can write there.
const PLACES = ['/home', '/etc', '/var', '/opt', '/srv', '/mnt', '/media', '/run', '/work'];
const IGNORED = new Set([`${HOME}/.npm`, '/work/node_modules/.cache', '/work/node_modules/.package-lock.json']);
function snapshot() {
  const found = new Map();
  const visit = (file) => {
    if (IGNORED.has(file) || path.basename(file) === '.bin') return;
    const about = fs.lstatSync(file, { bigint: true, throwIfNoEntry: false });
    if (!about) return;
    const entry = { folder: about.isDirectory(), mode: about.mode, linked: about.ctimeNs };
    if (!entry.folder) {
      entry.contents = `${about.size} ${about.mtimeNs}`;
      // The time of a change can be forged, so check the contents where it matters most.
      if (file.startsWith(HOME) && about.isFile() && about.size <= MAX_HASHED) {
        entry.contents += crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
      }
    }
    found.set(file, entry);
    if (entry.folder) for (const name of fs.readdirSync(file)) visit(path.join(file, name));
  };
  PLACES.forEach(visit);
  return found;
}

const scripted = config.packages.map((location) => `/work/node_modules/${location}/`);
function compare(before, after) {
  const changes = { written: [], deleted: [], linked: [], altered: [] };
  const changed = (file, list) => {
    if (!file.startsWith('/work/')) return list.push(file);
    // A package with scripts may change its own files. Nobody should change the rest.
    const own = scripted.some((folder) => `${file}/`.startsWith(folder));
    if (!own && !(after.get(file) ?? before.get(file)).folder) changes.altered.push(file);
  };
  for (const [file, now] of after) {
    const then = before.get(file);
    if (!then || then.folder !== now.folder || then.mode !== now.mode || then.contents !== now.contents) {
      changed(file, changes.written);
    } else if (file in config.files && then.linked !== now.linked) {
      changes.linked.push(file);
    }
  }
  for (const file of before.keys()) if (!after.has(file)) changed(file, changes.deleted);
  return changes;
}

const syscalls = [
  'open,openat,openat2,creat,truncate,link,linkat,symlink,symlinkat,mkdir,mkdirat,mknod,mknodat',
  'rmdir,unlink,unlinkat,rename,renameat,renameat2',
  'chdir,fchdir,clone,clone3,fork,vfork,execve',
  'connect,sendto,sendmsg,sendmmsg',
  // Asking whether a file exists shows interest in it, even when the answer is no.
  'access,faccessat,faccessat2,stat,lstat,newfstatat,statx',
].join(',');
const trace = [
  '-u', config.user, '--seccomp-bpf', '-ff', '-y', '-s', '4096', '--absolute-timestamps=format:unix,precision:ns',
  '-e', `trace=${syscalls}`, '-o', '/out/trace',
];
const options = { cwd: '/work', env: { ...process.env, HOME, USER: config.user, LOGNAME: config.user, ...config.env } };

function install() {
  // The project's own scripts are left out: its source files are not here for them to use.
  const skipped = ['/work', ...config.disabled.map((location) => `/work/node_modules/${location}`)];
  const { findGitPreparePackages } = require('/opt/whydunit/prepare.js');
  const gitPrepare = findGitPreparePackages('/work', new Set(config.packages));
  const command = gitPrepare.length > 0
    ? ['node', '/opt/whydunit/run.js']
    : ['node', '--require', '/opt/whydunit/switch.js', NPM, 'rebuild'];
  const input = gitPrepare.length > 0
    ? JSON.stringify({ skipped, gitPrepare })
    : JSON.stringify(skipped);
  return spawnSync('strace', [...trace, ...command], { ...options, input, stdio: ['pipe', 'inherit', 'inherit'] }).status ?? -1;
}

// Runs load.js once, and returns what it said about each way of loading.
async function attempt(name, ways) {
  const notes = '/out/notes';
  const file = fs.openSync(notes, 'w+');
  const source = fs.readFileSync('/opt/whydunit/load.js', 'utf8');
  const child = spawn('strace', [...trace, 'node', '-e', source, '--', name, ...ways], { ...options, stdio: ['ignore', 'ignore', 'ignore', file] });
  let late = false;
  let killer;
  // strace ends after the last process it follows, so nothing is left for the next package.
  const stop = () => {
    late = true;
    // Root lacks the power to stop another user's processes here, but that user has it.
    const kill = () => spawnSync('sh', ['-c', 'kill -s KILL -- -1'], { uid, gid });
    kill();
    killer = setInterval(kill, 200);
  };
  const timer = setTimeout(stop, LOAD_LIMIT);
  const code = await new Promise((resolve) => {
    child.on('error', () => resolve(-1));
    child.on('close', resolve);
  });
  clearTimeout(timer);
  clearInterval(killer);
  // The package can write here too, so read little and expect anything.
  const buffer = Buffer.alloc(16 * 1024);
  const text = buffer.toString('utf8', 0, fs.readSync(file, buffer, 0, buffer.length, 0));
  fs.closeSync(file);
  fs.rmSync(notes);
  const said = {};
  for (const line of text.split('\n')) {
    try {
      const { way, code, message } = JSON.parse(line);
      if (ways.includes(way)) said[way] ??= { code, message: String(message ?? '').slice(0, 200) };
    } catch {}
  }
  return { said, late, code };
}

// Returns why a package counts as not checked, or nothing if it loaded.
async function load(name) {
  if (!fs.existsSync(`/work/node_modules/${name}/package.json`)) return 'it is not installed here';
  if (isBuiltin(name)) return 'Node has a module of its own with this name, and a project gets that one instead';
  const { said, late, code } = await attempt(name, ['require', 'import']);
  if (!said.require) {
    // Loading it one way ended or blocked the process, so the other needs its own.
    await attempt(name, ['import']);
    if (late) return `it was still loading after ${LOAD_LIMIT / 1000} seconds`;
    return `it ended the program that loaded it (exit code ${code})`;
  }
  const refused = ['ERR_PACKAGE_PATH_NOT_EXPORTED', 'ERR_REQUIRE_ASYNC_MODULE'];
  const ok = (way) => said[way] && !said[way].code;
  // Many packages offer only one of the two on purpose.
  const failed = ['require', 'import'].find((way) => said[way]?.code && !(refused.includes(said[way].code) && (ok('require') || ok('import'))));
  if (failed) return `loading it with ${failed} failed: ${said[failed].message}`;
  if (late) return `it was ${said.import ? 'still running' : 'still loading'} after ${LOAD_LIMIT / 1000} seconds, and was stopped`;
  if (!said.import) return `it ended the program that loaded it (exit code ${code})`;
  if (code !== 0) return `it ended with an error after it was loaded (exit code ${code})`;
}

// One at a time, so that what one package leaves running cannot touch the next.
async function loadAll() {
  const started = Date.now();
  const notLoaded = {};
  // Loads nothing, so that a run always leaves a trace, even with every package off.
  await attempt('', []);
  for (const name of config.packages.filter((name) => !config.disabled.includes(name))) {
    const reason = Date.now() - started > LOADS_LIMIT ? 'there was no time left to load it' : await load(name);
    if (reason) notLoaded[name] = reason;
  }
  return notLoaded;
}

async function main() {
  // The install that came before left its own evidence here.
  if (config.load) for (const name of fs.readdirSync('/out')) fs.rmSync(`/out/${name}`);
  const before = snapshot();
  let status = 0;
  if (config.load) fs.writeFileSync('/out/loads.json', JSON.stringify(await loadAll()));
  else status = install();
  fs.writeFileSync('/out/changes.json', JSON.stringify(compare(before, snapshot())));
  const size = fs.readdirSync('/out').reduce((sum, name) => sum + fs.statSync(`/out/${name}`).size, 0);
  // Never fill the disk of the computer this is copied to. A missing trace spoils the run.
  if (size > MAX_EVIDENCE) for (const name of fs.readdirSync('/out')) fs.rmSync(`/out/${name}`);
  fs.writeFileSync('/out/exit.json', JSON.stringify({ exit_code: status }));
}
main();
