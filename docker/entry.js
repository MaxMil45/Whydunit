// Prepares one experiment inside the container, then runs the traced install.
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const config = JSON.parse(fs.readFileSync('/input/run.json', 'utf8'));
fs.cpSync('/input/tree', '/work', { recursive: true });
fs.mkdirSync('/home/node/.aws', { recursive: true });
fs.writeFileSync('/home/node/.aws/credentials', config.token);

const disabled = new Set(config.disabled_packages);
function stripScripts(modules) {
  if (!fs.existsSync(modules)) return;
  for (const entry of fs.readdirSync(modules, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const directory = path.join(modules, entry.name);
    if (entry.name.startsWith('@')) {
      stripScripts(directory);
      continue;
    }
    const manifest = path.join(directory, 'package.json');
    if (fs.existsSync(manifest)) {
      const contents = JSON.parse(fs.readFileSync(manifest, 'utf8'));
      if (disabled.has(contents.name)) {
        delete contents.scripts;
        fs.writeFileSync(manifest, JSON.stringify(contents));
      }
    }
    stripScripts(path.join(directory, 'node_modules'));
  }
}
stripScripts('/work/node_modules');

const syscalls = 'open,openat,creat,unlink,unlinkat,rename,renameat,renameat2,execve,connect';
const result = spawnSync(
  'strace',
  ['-ff', '-y', '-s', '4096', '-e', `trace=${syscalls}`, '-o', '/out/trace', 'npm', 'rebuild'],
  { cwd: '/work', env: { ...process.env, ...config.env }, stdio: ['ignore', 'inherit', 'inherit'] },
);
fs.writeFileSync('/out/exit.json', JSON.stringify({ exit_code: result.status ?? -1 }));
