const $ = (id) => document.getElementById(id);
const recording = await fetch('recording.json')
  .then((response) => (response.ok ? response.json() : Promise.reject(new Error(`status ${response.status}`))))
  .catch((error) => {
    $('stage').textContent = 'The recording could not be loaded. This page must be opened from a web server, not as a file.';
    document.querySelector('.controls').hidden = true;
    document.querySelector('.key').hidden = true;
    throw error;
  });
const { steps, packages } = recording;
const last = steps.length; // one stop past the final step shows the answer
const confirmed = steps.find((step) => step.stage === 'confirm' && step.seen === step.runs);
const without = steps.findLast((step) => step.stage === 'confirm' && step.seen === 0);
const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;

$('host').textContent = recording.host;
$('seek').max = last;
$('note').textContent =
  `This replays a real recording of ${recording.experiments} experiments. The packages, server and secrets are invented for this demo. ` +
  'Some packages act differently on a build server, so Whydunit tries both. Results cover only the conditions that were tested.';

const tiles = packages.map((name) => {
  const tile = document.createElement('li');
  const state = document.createElement('span');
  state.className = 'state';
  tile.append(name.split('/').pop(), state);
  $('packages').append(tile);
  return { tile, state };
});

for (const { token, sent } of recording.secrets) {
  const decoded = atob(sent);
  const at = decoded.indexOf(token);
  const list = document.createElement('dl');
  const add = (label, ...content) => {
    const term = document.createElement('dt');
    const detail = document.createElement('dd');
    term.textContent = label;
    detail.append(...content);
    list.append(term, detail);
  };
  const found = document.createElement('mark');
  found.textContent = token;
  add('Fake secret on the computer', token);
  add('What was sent', sent);
  add('Decoded', decoded.slice(0, at), found, decoded.slice(at + token.length));
  $('swaps').append(list);
}

const count = (n) => (n === 0 ? 'Everything off' : n === 1 ? '1 package on' : `${n} packages on`);
function describe(step) {
  const where = `${count(step.on.length)}, ${step.ci ? 'posing as a build server' : 'posing as a normal computer'}`;
  if (step.stage === 'baseline') return `First, see what is normal. ${where}.`;
  if (step.stage === 'search') return `Narrowing it down. ${where}.`;
  return `Checking the answer with new runs. ${where}.`;
}

let at = 0;
let timer = null;
function show(next) {
  at = Math.max(0, Math.min(last, next));
  const done = at === last;
  const step = done ? confirmed : steps[at];
  tiles.forEach(({ tile, state }, n) => {
    const on = step.on.includes(n);
    tile.className = done && on ? 'cause' : on ? 'on' : '';
    state.textContent = on ? (done ? ' cause' : ' on') : ' off';
  });
  $('stage').textContent = done ? `Proven after ${recording.experiments} experiments, including the secret test.` : describe(step);
  $('result').textContent = done
    ? `${step.on.map((n) => packages[n]).join(' and ')} did it: ${step.runs}/${step.runs} runs with it alone, ${without.seen}/${without.runs} without it. The fake secret was inside what it sent.`
    : step.runs === 1
      ? step.seen ? 'The call still happens.' : 'The call stops.'
      : `The call happens in ${step.seen} of ${step.runs} runs.`;
  $('result').className = step.seen ? 'seen' : '';
  $('secret').hidden = !done;
  $('seek').value = at;
  $('seek').setAttribute('aria-valuetext', done ? 'Answer' : `Step ${at + 1} of ${last}`);
  $('back').disabled = at === 0;
  $('next').disabled = done;
  if (done) stop();
}
function stop() {
  clearInterval(timer);
  timer = null;
  $('play').textContent = at === last ? 'Watch again' : at === 0 ? 'Find out why' : 'Keep going';
}
$('play').onclick = () => {
  if (timer) return stop();
  if (at === last) show(0);
  timer = setInterval(() => show(at + 1), calm ? 2500 : 1100);
  $('play').textContent = 'Pause';
};
const jump = (to) => { show(to); stop(); };
$('back').onclick = () => jump(at - 1);
$('next').onclick = () => jump(at + 1);
$('seek').oninput = (event) => jump(Number(event.target.value));
show(0);
