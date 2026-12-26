// Prepares one experiment inside the container, then runs the traced install.
// This runs as root and the install as `node`, so the evidence is out of its reach.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const NPM = '/usr/local/lib/node_modules/npm/bin/npm-cli.js';
const MAX_EVIDENCE = 512 * 1024 * 1024;
const MAX_HASHED = 1024 * 1024;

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
  if (!fs.existsSync(folder)) {
    fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
    fs.chownSync(folder, uid, gid);
  }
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
const before = snapshot();
const result = spawnSync(
  'strace',
  [
    '-u', config.user, '--seccomp-bpf', '-ff', '-y', '-s', '4096', '--absolute-timestamps=format:unix,precision:ns',
    '-e', `trace=${syscalls}`, '-o', '/out/trace',
    ...command,
  ],
  {
    cwd: '/work',
    env: { ...process.env, HOME, USER: config.user, LOGNAME: config.user, ...config.env },
    input,
    stdio: ['pipe', 'inherit', 'inherit'],
  },
);
fs.writeFileSync('/out/changes.json', JSON.stringify(compare(before, snapshot())));
const size = fs.readdirSync('/out').reduce((sum, name) => sum + fs.statSync(`/out/${name}`).size, 0);
// Never fill the disk of the computer this is copied to. A missing trace spoils the run.
if (size > MAX_EVIDENCE) for (const name of fs.readdirSync('/out')) fs.rmSync(`/out/${name}`);
fs.writeFileSync('/out/exit.json', JSON.stringify({ exit_code: result.status ?? -1 }));
