// Loaded into npm during fetch so pacote never runs `npm install` inside a git
// dependency's temporary clone folder (neither scripts nor devDependency fetches).
const file = require.resolve('/usr/local/lib/node_modules/npm/node_modules/pacote/lib/util/npm.js');
require(file);
require.cache[file].exports = async () => {};
