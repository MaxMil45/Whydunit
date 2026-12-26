// Runs `prepare` scripts for enabled git dependencies before `npm rebuild`,
// inside the isolated container and in each package's own folder so tracing
// attributes every action to that package.
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const NPM = '/usr/local/lib/node_modules/npm/bin/npm-cli.js';
const runScript = require('/usr/local/lib/node_modules/npm/node_modules/@npmcli/run-script');
const { PREPARE_SCRIPTS } = require('/opt/whydunit/prepare.js');

async function main() {
  // The list arrives on stdin, because arguments and variables can be read by any script.
  const { skipped, gitPrepare } = JSON.parse(fs.readFileSync(0, 'utf8'));
  const skipSet = new Set(skipped);

  for (const item of gitPrepare) {
    const pkgPath = path.join('/work/node_modules', item.location);
    if (skipSet.has(pkgPath)) continue;
    const manifestPath = path.join(pkgPath, 'package.json');
    if (!fs.existsSync(manifestPath)) continue;
    const pkg = JSON.parse(fs.readFileSync(manifestPath, 'utf8').replace(/^\uFEFF/, '')) ?? {};
    const scripts = pkg.scripts ?? {};
    for (const event of PREPARE_SCRIPTS) {
      if (typeof scripts[event] !== 'string' || !scripts[event]) continue;
      let code = 0;
      try {
        const result = await runScript({
          pkg,
          event,
          path: pkgPath,
          stdio: 'inherit',
          env: { ...process.env, npm_command: 'install' },
        });
        code = result.code ?? 0;
      } catch (err) {
        if (typeof err?.code !== 'number' && !err?.signal) throw err;
        code = typeof err?.code === 'number' && err.code > 0 ? err.code : 1;
      }
      if (code !== 0) {
        if (item.missingDevDeps) {
          // Real npm installs a git dependency's devDependencies before prepare.
          // We do not, so a failing prepare is not fatal and its install scripts still run.
          console.error(`Skipping remaining prepare scripts for ${item.location} (${event} exited ${code}): devDependencies are not installed.`);
          break;
        }
        if (item.optional) {
          // Real npm drops an optional git dependency whose prepare script fails
          // and does not run its later install scripts.
          skipSet.add(pkgPath);
          break;
        }
        process.exit(code);
      }
    }
  }

  const rebuild = spawnSync(
    process.execPath,
    ['--require', '/opt/whydunit/switch.js', NPM, 'rebuild'],
    {
      cwd: '/work',
      env: process.env,
      input: JSON.stringify([...skipSet]),
      stdio: ['pipe', 'inherit', 'inherit'],
    },
  );
  process.exit(rebuild.status ?? 1);
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
