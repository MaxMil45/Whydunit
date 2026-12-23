// Turns a raw run log into the small recording that the web page replays.
// Usage: node demo/export.js runs/<time>/forty.json
const fs = require('node:fs');
const path = require('node:path');

const HOST = 'collector.test';
const SECRET = '~/.aws/credentials';
const runs = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const packages = [...new Set(runs.flatMap((run) => run.enabled.flatMap((f) => f.Package ?? [])))].sort();
const saw = (run) => run.result.behaviours.some((b) => b.Connect === HOST);
if (runs.some((run) => !run.result.completed)) throw new Error('the log has an unfinished run');

const step = (stage, group) => ({
  stage,
  on: packages.flatMap((name, n) => (group[0].enabled.some((f) => f.Package === name) ? [n] : [])),
  ci: group[0].enabled.some((f) => f.Env === 'CI'),
  seen: group.filter(saw).length,
  runs: group.length,
});
/** Repeats of the same experiment take turns with others, so gather them. */
const repeated = (stage) => {
  const groups = Map.groupBy(runs.filter((run) => run.stage === stage), (run) => JSON.stringify(run.enabled));
  return [...groups.values()].map((group) => step(stage, group));
};
const swapped = Map.groupBy(
  runs.filter((run) => run.stage === 'secret' && saw(run)),
  (run) => run.secrets.values[SECRET][1],
);
const recording = {
  host: HOST,
  packages,
  experiments: runs.length,
  steps: [
    // The story starts with everything on, though the runs were interleaved.
    ...repeated('baseline').sort((a, b) => b.on.length - a.on.length || b.ci - a.ci),
    ...runs.filter((run) => run.stage === 'search').map((run) => step('search', [run])),
    ...repeated('confirm').sort((a, b) => b.seen - a.seen),
  ],
  secrets: [...swapped].map(([token, group]) => {
    const request = Buffer.from(group[0].result.payloads[HOST][0]).toString('utf8');
    return { token, sent: request.slice(request.indexOf('\n\n') + 2) };
  }),
};
for (const { token, sent } of recording.secrets) {
  if (!Buffer.from(sent, 'base64').includes(token)) throw new Error('the page says the secret was sent, but it was not');
}
if (recording.secrets.length !== 2) throw new Error('the log should have two different secrets');
fs.writeFileSync(path.join(__dirname, '../web/recording.json'), JSON.stringify(recording));
console.log(`${recording.steps.length} steps from ${runs.length} experiments`);
