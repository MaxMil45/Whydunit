// Finds git dependencies that run `prepare` scripts on install.
const fs = require('node:fs');
const path = require('node:path');

const PREPARE_SCRIPTS = ['preprepare', 'prepare', 'postprepare'];

function isGitResolved(resolved) {
  return (
    typeof resolved === 'string' &&
    /^(?:git(?:\+[a-z][a-z0-9+.-]*)?:\/\/|(?:github|gitlab|bitbucket|gist):)/i.test(resolved)
  );
}

// Reads package-lock.json and returns a Map of install path -> { optional } for git dependencies.
function readGitDependencies(workDir) {
  const lockPath = path.join(workDir, 'package-lock.json');
  const gitDeps = new Map();
  if (!fs.existsSync(lockPath)) return gitDeps;
  let lock;
  try {
    lock = JSON.parse(fs.readFileSync(lockPath, 'utf8').replace(/^\uFEFF/, ''));
  } catch {
    return gitDeps;
  }
  if (!lock || typeof lock !== 'object') return gitDeps;
  if (lock.lockfileVersion === 1) {
    const visit = (entries, prefix) => {
      if (!entries || typeof entries !== 'object') return;
      for (const [name, entry] of Object.entries(entries)) {
        if (!entry || typeof entry !== 'object') continue;
        const location = prefix + name;
        if (isGitResolved(entry.version)) {
          gitDeps.set(location, { optional: Boolean(entry.optional) });
        }
        visit(entry.dependencies, `${location}/node_modules/`);
      }
    };
    visit(lock.dependencies, '');
  } else if (lock.lockfileVersion === 2 || lock.lockfileVersion === 3) {
    const packages = lock.packages;
    if (!packages || typeof packages !== 'object') return gitDeps;
    for (const [key, entry] of Object.entries(packages)) {
      if (!key.startsWith('node_modules/') || !entry || typeof entry !== 'object') continue;
      if (isGitResolved(entry.resolved)) {
        gitDeps.set(key.slice('node_modules/'.length), { optional: Boolean(entry.optional) });
      }
    }
  }
  return gitDeps;
}

function readPrepareScripts(manifest) {
  const scripts = manifest?.scripts ?? {};
  const wanted = PREPARE_SCRIPTS.filter((name) => typeof scripts[name] === 'string' && scripts[name]);
  return Object.fromEntries(wanted.map((name) => [name, scripts[name]]));
}

// Lists git dependencies in node_modules that have preprepare, prepare or postprepare scripts.
function findGitPreparePackages(workDir, allowed) {
  const gitDeps = readGitDependencies(workDir);
  if (gitDeps.size === 0) return [];
  const found = [];
  for (const location of [...gitDeps.keys()].sort()) {
    if (allowed && !allowed.has(location)) continue;
    const manifestPath = path.join(workDir, 'node_modules', location, 'package.json');
    if (!fs.existsSync(manifestPath)) continue;
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8').replace(/^\uFEFF/, '')) ?? {};
    const scripts = readPrepareScripts(manifest);
    if (Object.keys(scripts).length === 0) continue;
    found.push({ location, optional: gitDeps.get(location).optional });
  }
  return found;
}

module.exports = { PREPARE_SCRIPTS, isGitResolved, readGitDependencies, readPrepareScripts, findGitPreparePackages };
