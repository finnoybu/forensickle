// Builds the two sites: gathers what the pages say (build_data.py), then
// builds each site. Run through npm, from this folder:
//
//     npm run data       only gather what the pages say
//     npm run build      gather, then build both sites
//     npm run preview    build for the preview addresses, and upload there
//
// This is a script and not a line in package.json so that it runs the
// same on Windows, macOS and Linux. A line there is run by the system's
// own shell, and the three do not agree on how to name Python or how to
// set a variable for one command.
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const site = join(dirname(fileURLToPath(import.meta.url)), '..');
const windows = process.platform === 'win32';
const asked = new Set(process.argv.slice(2));

// Where the preview is put, and the request to search engines to stay
// away from it.
if (asked.has('--preview')) {
  process.env.PUBLIC_WWW_URL = 'https://preview.forensickle-www.pages.dev';
  process.env.PUBLIC_DOCS_URL = 'https://preview.forensickle-docs.pages.dev';
  process.env.PUBLIC_NOINDEX = '1';
}

// Python 3 by whichever name this machine has for it. On Windows
// `python3` is often a shortcut to the Store that runs nothing, so each
// name is asked for its version first.
function python() {
  const names = windows ? [['python'], ['py', '-3'], ['python3']] : [['python3'], ['python']];
  for (const [command, ...first] of names) {
    const said = spawnSync(command, [...first, '--version'], { encoding: 'utf8' });
    if (said.status === 0 && /^Python 3\./.test((said.stdout || said.stderr || '').trim())) return [command, first];
  }
  console.error('error: Python 3 was not found. Install it, or put it on the PATH, and run this again.');
  process.exit(1);
}

function run(command, args, shell = false) {
  const done = spawnSync(command, args, { cwd: site, stdio: 'inherit', shell });
  if (done.status !== 0) process.exit(done.status ?? 1);
}

const [command, first] = python();
run(command, [...first, join(site, 'scripts', 'build_data.py')]);
if (!asked.has('--data-only')) {
  // npm is a script itself on Windows, so it is run through the shell
  // there, as one line: Node warns when a shell is given the parts of a
  // command to join for itself.
  for (const which of ['www', 'docs']) {
    if (windows) run(`npm run build -w ${which}`, [], true);
    else run('npm', ['run', 'build', '-w', which]);
  }
}
