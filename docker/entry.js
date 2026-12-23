// Prepares one experiment inside the container, then runs the traced install.
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const config = JSON.parse(fs.readFileSync('/input/run.json', 'utf8'));
// A fetched project is already in /work.
if (fs.existsSync('/input/tree')) fs.cpSync('/input/tree', '/work', { recursive: true });
fs.mkdirSync('/home/node/.aws', { recursive: true });
fs.writeFileSync('/home/node/.aws/credentials', config.token);

// Packages are identified by where they are installed, because names can lie.
for (const location of config.disabled_packages) {
  const manifest = path.join('/work/node_modules', location, 'package.json');
  const contents = JSON.parse(fs.readFileSync(manifest, 'utf8'));
  delete contents.scripts;
  // npm builds any package with a binding.gyp, unless it has its own install script.
  if (fs.existsSync(path.join(path.dirname(manifest), 'binding.gyp'))) contents.scripts = { install: 'true' };
  fs.writeFileSync(manifest, JSON.stringify(contents));
}

const syscalls = [
  'open,openat,openat2,creat,truncate,link,linkat,symlink,symlinkat,mkdir,mkdirat,mknod,mknodat',
  'rmdir,unlink,unlinkat,rename,renameat,renameat2',
  'chdir,fchdir,clone,clone3,fork,vfork,execve',
  'connect,sendto,sendmsg,sendmmsg',
].join(',');
const result = spawnSync(
  'strace',
  ['-ff', '-y', '-s', '4096', '-e', `trace=${syscalls}`, '-o', '/out/trace', 'npm', 'rebuild'],
  { cwd: '/work', env: { ...process.env, ...config.env }, stdio: ['ignore', 'inherit', 'inherit'] },
);
fs.writeFileSync('/out/exit.json', JSON.stringify({ exit_code: result.status ?? -1 }));
