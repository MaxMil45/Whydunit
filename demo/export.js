// Turns a raw run log into the small recording that the web page replays.
// Usage: node demo/export.js runs/<time>/forty.json
const fs = require('node:fs');
const path = require('node:path');

const HOST = 'collector.test';
const REPEATS = 5;
const runs = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const packages = [...new Set(runs.flatMap((run) => run.enabled.flatMap((f) => f.Package ?? [])))].sort();
const key = (run) => JSON.stringify(run.enabled);
const saw = (run) => run.result.behaviours.some((b) => b.Connect === HOST);

if (runs.some((run) => !run.result.completed)) throw new Error('the log has an unfinished run');
// Order of an investigation: three baselines, the search, confirmations, then two secret tests.
const secretRuns = runs.slice(-REPEATS * 4);
const middle = runs.slice(REPEATS * 3, -REPEATS * 4);
let confirmFrom = 0;
while (key(middle[confirmFrom]) !== key(middle[confirmFrom + 1])) confirmFrom += 1;

const step = (stage, group) => ({
  stage,
  on: packages.flatMap((name, n) => (group[0].enabled.some((f) => f.Package === name) ? [n] : [])),
  ci: group[0].enabled.some((f) => f.Env === 'CI'),
  seen: group.filter(saw).length,
  runs: group.length,
});
const groups = (list) => Array.from({ length: list.length / REPEATS }, (_, n) => list.slice(n * REPEATS, (n + 1) * REPEATS));
const body = (token) => {
  const run = secretRuns.find((r) => r.token === token);
  const request = Buffer.from(run.result.payloads[HOST][0]).toString('utf8');
  return request.slice(request.indexOf('\n\n') + 2);
};
const tokens = [...new Set(secretRuns.map((run) => run.token))].sort();
const recording = {
  host: HOST,
  packages,
  experiments: runs.length,
  steps: [
    ...groups(runs.slice(0, REPEATS * 3)).map((group) => step('baseline', group)),
    ...middle.slice(0, confirmFrom).map((run) => step('search', [run])),
    ...groups(middle.slice(confirmFrom)).map((group) => step('confirm', group)),
  ],
  secrets: tokens.map((token) => ({ token, sent: body(token) })),
};
fs.writeFileSync(path.join(__dirname, '../web/recording.json'), JSON.stringify(recording));
console.log(`${recording.steps.length} steps from ${runs.length} experiments`);
