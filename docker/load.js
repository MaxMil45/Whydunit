// Loads one package the way a project would. It is passed to `node -e`, so names are
// looked up from the project's folder and no file here shows up as the main program.
const { writeSync } = require('node:fs');
const [name, ...ways] = process.argv.slice(1);
const say = (way, code, message) => writeSync(3, `${JSON.stringify({ way, code, message })}\n`);
const text = (value) => String(value ?? '').split('\n')[0].slice(0, 200);

(async () => {
  for (const way of ways) {
    try {
      if (way === 'require') require(name);
      else await import(name);
      say(way);
    } catch (error) {
      try {
        say(way, text(error?.code) || 'failed', text(error?.message ?? error));
      } catch {
        say(way, 'failed', 'an error that could not be read');
      }
    }
  }
})();
