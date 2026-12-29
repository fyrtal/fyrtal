// Tests for ../specedit.js.
//
//   node --test crates/fyrtal-control/ui/tests/
//
// Only node:test and node:assert. `specedit.js` is imported directly: Node
// detects ES module syntax in a `.js` file that has no package.json next to
// it, so no package.json is needed in a directory that exists to be embedded
// into a Rust binary.
//
// Where a test needs to know what a YAML text MEANS it asks Ruby's YAML
// parser (always present on macOS). Without ruby those tests are skipped
// with a visible reason.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

import {
  addService,
  addDatabase,
  addJob,
  addBucket,
  addSpecSecret,
  setDatabaseBackup,
  setRoute,
  diffLines,
  removeResource,
  addUse,
  removeUse,
  setField,
  renameResource,
  resourceRange,
  listResources,
  usesOf,
  setUsePort,
  validName,
} from '../specedit.js';

/** listResources without `ports`, for the many tests that are about names only. */
const listNames = (text) => listResources(text).map(({ kind, name, uses }) => ({ kind, name, uses }));

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SPECS_DIR = path.resolve(HERE, '../../../../dev/specs');

const RUBY_SCRIPT = `
require 'yaml'; require 'json'
docs = JSON.parse(STDIN.read)
out = docs.map do |d|
  begin
    { 'ok' => YAML.safe_load(d) }
  rescue Exception => e
    { 'err' => e.class.to_s + ': ' + e.message }
  end
end
puts JSON.generate(out)
`;

const RUBY = ['/usr/bin/ruby', 'ruby'].find((bin) => {
  const r = spawnSync(bin, ['-ryaml', '-rjson', '-e', 'puts 1'], { encoding: 'utf8' });
  return r.status === 0;
});
const NO_RUBY = RUBY ? false : 'skipped: ruby not found';

/** Parses many YAML texts in one ruby process; throws if any is not valid YAML. */
function parseAll(texts) {
  const r = spawnSync(RUBY, ['-e', RUBY_SCRIPT], {
    input: JSON.stringify(texts),
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
  });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout).map((x, i) => {
    if (x.err) assert.fail(`not valid YAML (${x.err}):\n${texts[i]}`);
    return x.ok;
  });
}
const parse = (text) => parseAll([text])[0];

/** `text` with the single occurrence of `find` replaced: the expected result of a local edit. */
function rep(text, find, replacement) {
  const at = text.indexOf(find);
  assert.ok(at >= 0, `fixture does not contain ${JSON.stringify(find)}`);
  assert.equal(text.indexOf(find, at + 1), -1, `fixture contains ${JSON.stringify(find)} twice`);
  return text.slice(0, at) + replacement + text.slice(at + find.length);
}

const crlf = (text) => text.replace(/\n/g, '\r\n');
const wide = (text) => text.replace(/^ +/gm, (m) => m + m); // 2-space -> 4-space indentation
const throwsMsg = (fn, re) =>
  assert.throws(fn, (err) => {
    assert.equal(Object.getPrototypeOf(err), Error.prototype, 'must be a plain Error');
    assert.match(err.message, re);
    return true;
  });

const SHOP = `apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop
spec:
  zone: dev-1
  secrets: [SESSION_KEY]
  services:
    web:
      image: ghcr.io/acme/web:v1   # comment
      port: 8080
      replicas: 2
      host: shop.example.com
      resources:
        cpu: 0.2
        memory: 128Mi
      uses: [api]
    api:
      image: ghcr.io/acme/api:v1
      port: 9000
      uses:
        - main
  jobs:
    migrate:
      image: ghcr.io/acme/api:v1
      command: ["./migrate"]
      run: beforeDeploy
      uses: [main]
  databases:
    main:
      engine: postgres
      storage: 1Gi
`;

const HEAD = `apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: t
spec:
  zone: dev-1
`;

// A file with comments, blank lines between sections and odd spacing.
const COMMENTED = `# The shop.
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop

spec:
  zone: dev-1   # where it runs

  # Everything that serves requests.
  services:
    # The front end.
    # Talks to the API only.
    web:
      image: 'ghcr.io/acme/web:v1'
      uses: [ api, main ]   # in this order
      # scaled by hand
      replicas: 2

    # The API.
    api:
      image: "ghcr.io/acme/api:v1" # pinned
      uses:
      - main   # the only database
      - cache

    cache:
      image: redis:7

  # State.
  databases:
    main:
      engine: postgres
      storage: 1Gi

# The end.
`;

// `uses` in its mapping forms: a local port per dependency.
const MAPPED = HEAD + `  services:
    web:
      image: w:1
      uses:   # deps
        api: 10000   # http
        "main": 5432
    api:
      image: a:1
      uses: {main: 5432, cache: 6379}  # flow
    cache:
      image: c:1
  databases:
    main:
      engine: postgres
      storage: 1Gi
`;

// ---------------------------------------------------------------------------
// validName
// ---------------------------------------------------------------------------

test('validName accepts lowercase names with digits and inner dashes', () => {
  for (const n of ['a', 'web', 'web-2', 'a1-b2-c3', 'a'.repeat(30)]) assert.equal(validName(n), true, n);
});

test('validName rejects everything else', () => {
  for (const n of ['', 'Web', '1web', '-web', 'web-', 'we_b', 'we.b', 'we b', 'a'.repeat(31), 'wéb', null, undefined, 5, {}]) {
    assert.equal(validName(n), false, String(n));
  }
});

// ---------------------------------------------------------------------------
// addService
// ---------------------------------------------------------------------------

test('addService appends at the end of the services section', () => {
  const out = addService(SHOP, 'worker', { image: 'ghcr.io/acme/worker:v1' });
  assert.equal(out, rep(SHOP, '  jobs:\n', '    worker:\n      image: ghcr.io/acme/worker:v1\n  jobs:\n'));
});

test('addService writes port, replicas and resources in that order', () => {
  const out = addService(SHOP, 'worker', { image: 'w:1', port: 7000, replicas: 3, cpu: 0.5, memory: '256Mi' });
  assert.equal(
    out,
    rep(
      SHOP,
      '  jobs:\n',
      '    worker:\n      image: w:1\n      port: 7000\n      replicas: 3\n      resources:\n        cpu: 0.5\n        memory: 256Mi\n  jobs:\n',
    ),
  );
});

test('addService writes only the resources that were given', () => {
  const out = addService(HEAD, 'a', { image: 'x', memory: '1Gi' });
  assert.equal(out, HEAD + '  services:\n    a:\n      image: x\n      resources:\n        memory: 1Gi\n');
});

test('addService creates the services section at the end of spec', () => {
  const text = HEAD + '  databases:\n    main:\n      engine: postgres\n      storage: 1Gi\n';
  assert.equal(addService(text, 'web', { image: 'x:1', port: 80 }), text + '  services:\n    web:\n      image: x:1\n      port: 80\n');
});

test('addService inserts a new section before what follows spec', () => {
  const text = HEAD + '\n# trailing comment\nextra: 1\n';
  assert.equal(addService(text, 'web', { image: 'x' }), HEAD + '  services:\n    web:\n      image: x\n' + '\n# trailing comment\nextra: 1\n');
});

test('addService turns an empty `services: {}` into a block', () => {
  const text = HEAD + '  services: {}  # none yet\n  jobs: {}\n';
  assert.equal(addService(text, 'web', { image: 'x' }), HEAD + '  services:  # none yet\n    web:\n      image: x\n  jobs: {}\n');
});

test('addService fills a section that has a key but nothing under it', () => {
  const text = HEAD + '  services:\n  jobs:\n';
  assert.equal(addService(text, 'web', { image: 'x' }), HEAD + '  services:\n    web:\n      image: x\n  jobs:\n');
});

test('addService follows 4-space indentation', () => {
  const text = wide(SHOP);
  const out = addService(text, 'worker', { image: 'w:1', cpu: 1 });
  assert.equal(out, rep(text, '    jobs:\n', '        worker:\n            image: w:1\n            resources:\n                cpu: 1\n    jobs:\n'));
});

test('addService follows 3-space and 1-space indentation', () => {
  const three = 'spec:\n   zone: z\n';
  assert.equal(addService(three, 'a', { image: 'x' }), three + '   services:\n      a:\n         image: x\n');
  const one = 'spec:\n zone: z\n services:\n  b:\n   image: y\n';
  assert.equal(addService(one, 'a', { image: 'x' }), one + '  a:\n   image: x\n');
});

test('addService uses the section\'s own indentation when it differs from the step', () => {
  const text = 'spec:\n  zone: z\n  services:\n      b:\n          image: y\n';
  assert.equal(addService(text, 'a', { image: 'x' }), text + '      a:\n        image: x\n');
});

test('addService keeps CRLF line endings', () => {
  const text = crlf(SHOP);
  const out = addService(text, 'worker', { image: 'w:1' });
  assert.equal(out, rep(text, '  jobs:\r\n', '    worker:\r\n      image: w:1\r\n  jobs:\r\n'));
  assert.equal(/[^\r]\n/.test(out), false);
});

test('addService keeps a missing final newline missing', () => {
  const text = HEAD + '  services:\n    a:\n      image: x';
  assert.equal(addService(text, 'b', { image: 'y:1' }), text + '\n    b:\n      image: y:1');
});

test('addService inserts before the blank lines that separate sections', () => {
  const out = addService(COMMENTED, 'worker', { image: 'w:1' });
  assert.equal(out, rep(COMMENTED, '      image: redis:7\n', '      image: redis:7\n    worker:\n      image: w:1\n'));
});

test('addService at the end of the file leaves trailing blank lines after the block', () => {
  const text = HEAD + '  services:\n    a:\n      image: x\n\n\n';
  assert.equal(addService(text, 'b', { image: 'y:1' }), HEAD + '  services:\n    a:\n      image: x\n    b:\n      image: y:1\n\n\n');
});

test('addService quotes an image that YAML would misread', () => {
  const out = addService(HEAD, 'a', { image: 'img #1' });
  assert.equal(out, HEAD + '  services:\n    a:\n      image: "img #1"\n');
});

test('addService quotes a name that YAML would read as a boolean', () => {
  assert.equal(addService(HEAD, 'no', { image: 'x' }), HEAD + '  services:\n    "no":\n      image: x\n');
});

test('addService refuses a name that exists in any section', () => {
  throwsMsg(() => addService(SHOP, 'web', { image: 'x' }), /services\.web already exists/);
  throwsMsg(() => addService(SHOP, 'main', { image: 'x' }), /databases\.main already exists/);
  throwsMsg(() => addService(SHOP, 'migrate', { image: 'x' }), /jobs\.migrate already exists/);
});

test('addService refuses invalid names and options', () => {
  throwsMsg(() => addService(SHOP, 'Web', { image: 'x' }), /"Web" is not a valid name/);
  throwsMsg(() => addService(SHOP, 'web-', { image: 'x' }), /not a valid name/);
  throwsMsg(() => addService(SHOP, undefined, { image: 'x' }), /not a valid name/);
  throwsMsg(() => addService(SHOP, 'x', {}), /image is required/);
  throwsMsg(() => addService(SHOP, 'x'), /image is required/);
  throwsMsg(() => addService(SHOP, 'x', { image: 'i', port: 70000 }), /port must be a whole number/);
  throwsMsg(() => addService(SHOP, 'x', { image: 'i', replicas: 1.5 }), /replicas must be a whole number/);
  throwsMsg(() => addService(SHOP, 'x', { image: 'i', cpu: 'lots' }), /cpu must be a number/);
});

test('addService refuses a document without a block-style spec', () => {
  throwsMsg(() => addService('kind: Application\n', 'a', { image: 'x' }), /no top-level "spec:" key/);
  throwsMsg(() => addService('', 'a', { image: 'x' }), /no top-level "spec:" key/);
  throwsMsg(() => addService('spec: {zone: dev-1}\n', 'a', { image: 'x' }), /spec is written on one line; edit the text instead/);
  throwsMsg(() => addService('spec: *base\n', 'a', { image: 'x' }), /spec uses a YAML anchor or alias/);
  throwsMsg(() => addService(42, 'a', { image: 'x' }), /must be text/);
});

test('addService refuses a section written on one line', () => {
  const text = HEAD + '  services: {web: {image: x}}\n';
  throwsMsg(() => addService(text, 'a', { image: 'x' }), /spec\.services is written on one line; edit the text instead/);
  throwsMsg(() => addDatabase(text, 'a', { storage: '1Gi' }), /spec\.services is written on one line/);
});

// ---------------------------------------------------------------------------
// addDatabase, addJob
// ---------------------------------------------------------------------------

test('addDatabase appends with engine postgres', () => {
  assert.equal(addDatabase(SHOP, 'audit', { storage: '5Gi' }), SHOP + '    audit:\n      engine: postgres\n      storage: 5Gi\n');
});

test('addDatabase writes the version as a string', () => {
  const out = addDatabase(SHOP, 'audit', { storage: '5Gi', version: '17' });
  assert.equal(out, SHOP + '    audit:\n      engine: postgres\n      version: "17"\n      storage: 5Gi\n');
  assert.equal(addDatabase(SHOP, 'audit', { storage: '5Gi', version: 16 }), SHOP + '    audit:\n      engine: postgres\n      version: "16"\n      storage: 5Gi\n');
});

test('addDatabase creates the databases section', () => {
  const text = HEAD + '  services:\n    web:\n      image: x\n';
  assert.equal(addDatabase(text, 'main', { storage: '1Gi' }), text + '  databases:\n    main:\n      engine: postgres\n      storage: 1Gi\n');
});

test('addDatabase requires storage', () => {
  throwsMsg(() => addDatabase(SHOP, 'audit', {}), /storage is required/);
  throwsMsg(() => addDatabase(SHOP, 'audit', { storage: ' ' }), /storage is required/);
});

test('addJob appends with command and run', () => {
  const out = addJob(SHOP, 'seed', { image: 'ghcr.io/acme/api:v1', command: ['./seed', '--all', 'a b'], run: 'manual' });
  assert.equal(
    out,
    rep(SHOP, '  databases:\n', '    seed:\n      image: ghcr.io/acme/api:v1\n      command: ["./seed", "--all", "a b"]\n      run: manual\n  databases:\n'),
  );
});

test('addJob with only an image, creating the section', () => {
  assert.equal(addJob(HEAD, 'seed', { image: 'x' }), HEAD + '  jobs:\n    seed:\n      image: x\n');
});

test('addJob refuses bad options', () => {
  throwsMsg(() => addJob(SHOP, 'seed', { image: 'x', run: 'sometimes' }), /run must be "manual", "beforeDeploy" or "schedule"/);
  throwsMsg(() => addJob(SHOP, 'seed', { image: 'x', command: './seed' }), /command must be a list of strings/);
  throwsMsg(() => addJob(SHOP, 'seed', { command: [] }), /image is required/);
});

// ---------------------------------------------------------------------------
// removeResource
// ---------------------------------------------------------------------------

test('removeResource removes the block and flow references to it', () => {
  const out = removeResource(SHOP, 'api');
  let want = rep(SHOP, '    api:\n      image: ghcr.io/acme/api:v1\n      port: 9000\n      uses:\n        - main\n', '');
  want = rep(want, '      uses: [api]\n', '');
  assert.equal(out, want);
});

test('removeResource removes block references and an emptied section', () => {
  const out = removeResource(SHOP, 'main');
  let want = rep(SHOP, '  databases:\n    main:\n      engine: postgres\n      storage: 1Gi\n', '');
  want = rep(want, '      uses:\n        - main\n', '');
  want = rep(want, '      uses: [main]\n', '');
  assert.equal(out, want);
});

test('removeResource removes a section in the middle when it becomes empty', () => {
  assert.equal(
    removeResource(SHOP, 'migrate'),
    rep(SHOP, '  jobs:\n    migrate:\n      image: ghcr.io/acme/api:v1\n      command: ["./migrate"]\n      run: beforeDeploy\n      uses: [main]\n', ''),
  );
});

test('removeResource takes the comment lines attached above the key', () => {
  const out = removeResource(COMMENTED, 'web');
  const want = rep(
    COMMENTED,
    "    # The front end.\n    # Talks to the API only.\n    web:\n      image: 'ghcr.io/acme/web:v1'\n      uses: [ api, main ]   # in this order\n      # scaled by hand\n      replicas: 2\n\n",
    '',
  );
  assert.equal(out, want);
});

test('removeResource keeps one name in a list and leaves other comments alone', () => {
  const out = removeResource(COMMENTED, 'cache');
  let want = rep(COMMENTED, '    cache:\n      image: redis:7\n\n', '');
  want = rep(want, '      - cache\n', '');
  assert.equal(out, want);
});

test('removeResource removes a section together with its attached comment', () => {
  const out = removeResource(COMMENTED, 'main');
  let want = rep(COMMENTED, '  # State.\n  databases:\n    main:\n      engine: postgres\n      storage: 1Gi\n\n', '');
  want = rep(want, 'uses: [ api, main ]   # in this order', 'uses: [ api ]   # in this order');
  want = rep(want, '      - main   # the only database\n', '');
  assert.equal(out, want);
});

test('removeResource keeps a comment separated by a blank line', () => {
  const text = HEAD + '  services:\n    # about the section\n\n    a:\n      image: x\n    b:\n      image: y\n';
  assert.equal(removeResource(text, 'a'), HEAD + '  services:\n    # about the section\n\n    b:\n      image: y\n');
});

test('removeResource does not leave a blank line under the section key', () => {
  const text = HEAD + '  services:\n    a:\n      image: x\n\n    b:\n      image: y\n';
  assert.equal(removeResource(text, 'a'), HEAD + '  services:\n    b:\n      image: y\n');
});

test('removeResource of the last block does not leave blank lines at the end', () => {
  const text = HEAD + '  services:\n    a:\n      image: x\n\n    b:\n      image: y\n';
  assert.equal(removeResource(text, 'b'), HEAD + '  services:\n    a:\n      image: x\n');
});

test('removeResource of the only resource leaves the rest of spec', () => {
  const text = HEAD + '  services:\n    a:\n      image: x\n';
  assert.equal(removeResource(text, 'a'), HEAD);
});

test('removeResource leaves a block scalar that mentions the name alone', () => {
  const text = HEAD + '  services:\n    a:\n      image: x\n      command:\n        - sh\n        - |\n          # uses: [b]\n          b:\n            echo b\n    b:\n      image: y\n';
  assert.equal(removeResource(text, 'b'), rep(text, '    b:\n      image: y\n', ''));
});

test('removeResource handles quoted keys and quoted references', () => {
  const text = HEAD + '  services:\n    "a":\n      image: x\n      uses: ["b", \'c\']\n    \'b\':\n      image: y\n    c:\n      image: z\n';
  assert.equal(removeResource(text, 'b'), HEAD + '  services:\n    "a":\n      image: x\n      uses: [\'c\']\n    c:\n      image: z\n');
});

test('removeResource can remove a resource written on one line', () => {
  const text = HEAD + '  services:\n    a: {image: x}\n    b:\n      image: y\n';
  assert.equal(removeResource(text, 'a'), HEAD + '  services:\n    b:\n      image: y\n');
});

test('removeResource refuses when a one-line resource refers to the name', () => {
  const text = HEAD + '  services:\n    a: {image: x, uses: [b]}\n    b:\n      image: y\n';
  throwsMsg(() => removeResource(text, 'b'), /services\.a is written on one line and refers to "b"; edit the text instead/);
  // ...but not when it refers to something else.
  const other = HEAD + '  services:\n    a: {image: x, uses: [c]}\n    b:\n      image: y\n    c:\n      image: z\n';
  assert.equal(removeResource(other, 'b'), rep(other, '    b:\n      image: y\n', ''));
});

test('removeResource refuses a block that defines an anchor', () => {
  const text = HEAD + '  services:\n    a:\n      image: x\n      resources: &small\n        cpu: 0.1\n    b:\n      image: y\n      resources: *small\n';
  throwsMsg(() => removeResource(text, 'a'), /services\.a defines a YAML anchor/);
  assert.equal(removeResource(text, 'b'), rep(text, '    b:\n      image: y\n      resources: *small\n', ''));
});

test('removeResource twice: the second call says the name is unknown', () => {
  const once = removeResource(SHOP, 'api');
  throwsMsg(() => removeResource(once, 'api'), /there is no service, job or database named "api"/);
  throwsMsg(() => removeResource(SHOP, 'nope'), /no service, job or database named "nope"/);
});

test('removeResource keeps CRLF and 4-space files intact', () => {
  const text = crlf(wide(SHOP));
  let want = rep(text, crlf(wide('    api:\n      image: ghcr.io/acme/api:v1\n      port: 9000\n      uses:\n        - main\n')), '');
  want = rep(want, crlf(wide('      uses: [api]\n')), '');
  assert.equal(removeResource(text, 'api'), want);
});

// ---------------------------------------------------------------------------
// addUse
// ---------------------------------------------------------------------------

test('addUse appends to a flow list', () => {
  assert.equal(addUse(SHOP, 'web', 'main'), rep(SHOP, 'uses: [api]', 'uses: [api, main]'));
});

test('addUse keeps the spacing and trailing comment of a flow list', () => {
  assert.equal(addUse(COMMENTED, 'web', 'cache'), rep(COMMENTED, 'uses: [ api, main ]   # in this order', 'uses: [ api, main, cache ]   # in this order'));
});

test('addUse appends to a block list with the indentation of its items', () => {
  assert.equal(addUse(SHOP, 'api', 'web'), rep(SHOP, '        - main\n', '        - main\n        - web\n'));
});

test('addUse appends to a block list whose items are level with the key', () => {
  const text = rep(COMMENTED, '      - cache\n', '');
  assert.equal(addUse(text, 'api', 'cache'), COMMENTED);
});

test('addUse copies the dash spacing of the last item', () => {
  const text = HEAD + '  services:\n    a:\n      image: x\n      uses:\n          -   b\n    b:\n      image: y\n    c:\n      image: z\n';
  assert.equal(addUse(text, 'a', 'c'), rep(text, '          -   b\n', '          -   b\n          -   c\n'));
});

test('addUse creates the key when absent', () => {
  const out = addUse(SHOP, 'migrate', 'api');
  assert.equal(out, rep(SHOP, 'uses: [main]', 'uses: [main, api]'));
  const text = rep(SHOP, '      run: beforeDeploy\n      uses: [main]\n', '      run: beforeDeploy\n');
  assert.equal(addUse(text, 'migrate', 'main'), rep(SHOP, '      uses: [main]\n', '      uses: [main]\n'));
});

test('addUse creates the key after the last field, block scalars included', () => {
  const text = HEAD + '  services:\n    a:\n      image: x\n      command:\n        - sh\n        - |\n          while true; do\n            echo hi   # not a comment\n          done\n    b:\n      image: y\n';
  assert.equal(addUse(text, 'a', 'b'), rep(text, '          done\n', '          done\n      uses: [b]\n'));
});

test('addUse fills `uses: []`, `uses:` and `uses: null`', () => {
  for (const [before, after] of [
    ['uses: []', 'uses: [b]'],
    ['uses: [ ]  # none', 'uses: [b]  # none'],
    ['uses:', 'uses: [b]'],
    ['uses:   # none', 'uses: [b]   # none'],
    ['uses: null', 'uses: [b]'],
    ['uses: ~ # x', 'uses: [b] # x'],
  ]) {
    const text = HEAD + `  services:\n    a:\n      image: x\n      ${before}\n    b:\n      image: y\n`;
    assert.equal(addUse(text, 'a', 'b'), rep(text, before + '\n', after + '\n'), before);
  }
});

test('addUse keeps a trailing comma in a flow list', () => {
  const text = HEAD + '  services:\n    a:\n      image: x\n      uses: [b,]\n    b:\n      image: y\n    c:\n      image: z\n';
  assert.equal(addUse(text, 'a', 'c'), rep(text, '[b,]', '[b, c,]'));
});

test('addUse is idempotent', () => {
  assert.equal(addUse(SHOP, 'web', 'api'), SHOP);
  assert.equal(addUse(SHOP, 'api', 'main'), SHOP);
  const once = addUse(SHOP, 'web', 'main');
  assert.equal(addUse(once, 'web', 'main'), once);
  const quoted = rep(SHOP, 'uses: [api]', 'uses: ["api"]');
  assert.equal(addUse(quoted, 'web', 'api'), quoted);
});

test('addUse works in CRLF and 4-space files', () => {
  const text = crlf(wide(SHOP));
  assert.equal(addUse(text, 'web', 'main'), rep(text, 'uses: [api]', 'uses: [api, main]'));
  assert.equal(addUse(text, 'api', 'web'), rep(text, '                - main\r\n', '                - main\r\n                - web\r\n'));
  const noUses = rep(text, '            uses: [api]\r\n', '');
  assert.equal(addUse(noUses, 'web', 'api'), rep(noUses, '                memory: 128Mi\r\n', '                memory: 128Mi\r\n            uses: [api]\r\n'));
});

test('addUse refuses unknown, wrong-kind and self references', () => {
  throwsMsg(() => addUse(SHOP, 'nope', 'api'), /no service, job or database named "nope"/);
  throwsMsg(() => addUse(SHOP, 'web', 'nope'), /no service, job or database named "nope"/);
  throwsMsg(() => addUse(SHOP, 'main', 'api'), /databases\.main is a database; only services and jobs can use something/);
  throwsMsg(() => addUse(SHOP, 'web', 'migrate'), /jobs\.migrate is a job; only services and databases can be used/);
  throwsMsg(() => addUse(SHOP, 'web', 'web'), /services\.web cannot use itself/);
});

test('addUse refuses lists it cannot edit safely', () => {
  const mk = (uses) => HEAD + `  services:\n    a:\n      image: x\n${uses}    b:\n      image: y\n`;
  throwsMsg(() => addUse(mk('      uses: [c,\n        d]\n'), 'a', 'b'), /services\.a\.uses spans several lines in \[ \] form; edit the text instead/);
  throwsMsg(() => addUse(mk('      uses: *deps\n'), 'a', 'b'), /services\.a\.uses uses a YAML anchor or alias/);
  throwsMsg(() => addUse(mk('      uses: [*dep]\n'), 'a', 'b'), /services\.a\.uses uses a YAML anchor or alias/);
  throwsMsg(() => addUse(mk('      uses: &deps [c]\n'), 'a', 'b'), /services\.a\.uses uses a YAML anchor or alias/);
  throwsMsg(() => addUse(mk('      uses: [[c]]\n'), 'a', 'b'), /services\.a\.uses is not a simple list of names/);
  throwsMsg(() => addUse(mk('      uses: c\n'), 'a', 'b'), /services\.a\.uses is not a simple list of names/);
  throwsMsg(() => addUse(mk('      uses:\n        - name: c\n'), 'a', 'b'), /services\.a\.uses is not a simple list of names/);
  throwsMsg(() => addUse(mk('      uses:\n        c: x\n'), 'a', 'b'), /services\.a\.uses has a port that is not a plain whole number from 1 to 65535/);
  throwsMsg(() => addUse(mk('      uses: [c]\n      uses: [d]\n'), 'a', 'b'), /services\.a\.uses appears more than once/);
});

test('addUse refuses a resource on one line, with an alias or a merge key', () => {
  const mk = (a) => HEAD + `  services:\n${a}    b:\n      image: y\n`;
  throwsMsg(() => addUse(mk('    a: {image: x}\n'), 'a', 'b'), /^services\.a is written on one line; edit the text instead$/);
  throwsMsg(() => addUse(mk('    a: *base\n'), 'a', 'b'), /services\.a uses a YAML anchor or alias; edit the text instead/);
  throwsMsg(() => addUse(mk('    a: &a\n      image: x\n'), 'a', 'b'), /services\.a uses a YAML anchor or alias/);
  throwsMsg(() => addUse(mk('    a:\n      <<: *base\n      image: x\n'), 'a', 'b'), /services\.a uses a YAML merge key \(<<\); edit the text instead/);
  // The target may be written any way: it is not touched.
  const text = HEAD + '  services:\n    a:\n      image: x\n    b: {image: y}\n';
  assert.equal(addUse(text, 'a', 'b'), rep(text, '      image: x\n', '      image: x\n      uses: [b]\n'));
});

// ---------------------------------------------------------------------------
// removeUse
// ---------------------------------------------------------------------------

test('removeUse removes the first, middle and last name of a flow list', () => {
  const text = rep(SHOP, 'uses: [api]', 'uses: [api, main, cache]  # deps');
  assert.equal(removeUse(text, 'web', 'api'), rep(text, '[api, main, cache]', '[main, cache]'));
  assert.equal(removeUse(text, 'web', 'main'), rep(text, '[api, main, cache]', '[api, cache]'));
  assert.equal(removeUse(text, 'web', 'cache'), rep(text, '[api, main, cache]', '[api, main]'));
});

test('removeUse keeps the inner spacing of a flow list', () => {
  assert.equal(removeUse(COMMENTED, 'web', 'api'), rep(COMMENTED, '[ api, main ]', '[ main ]'));
  assert.equal(removeUse(COMMENTED, 'web', 'main'), rep(COMMENTED, '[ api, main ]', '[ api ]'));
});

test('removeUse of the last name removes the key', () => {
  assert.equal(removeUse(SHOP, 'web', 'api'), rep(SHOP, '      uses: [api]\n', ''));
  assert.equal(removeUse(SHOP, 'api', 'main'), rep(SHOP, '      uses:\n        - main\n', ''));
});

test('removeUse removes one line of a block list', () => {
  assert.equal(removeUse(COMMENTED, 'api', 'main'), rep(COMMENTED, '      - main   # the only database\n', ''));
  assert.equal(removeUse(COMMENTED, 'api', 'cache'), rep(COMMENTED, '      - cache\n', ''));
});

test('removeUse of the last block item at the end of the file', () => {
  const text = HEAD + '  services:\n    a:\n      image: x\n      uses:\n        - b\n';
  assert.equal(removeUse(text, 'a', 'b'), HEAD + '  services:\n    a:\n      image: x\n');
});

test('removeUse understands quoted names and removes repeats', () => {
  const text = rep(SHOP, 'uses: [api]', 'uses: ["api", main, \'api\']');
  assert.equal(removeUse(text, 'web', 'api'), rep(text, '["api", main, \'api\']', '[main]'));
});

test('removeUse of a missing name changes nothing, twice is the same as once', () => {
  assert.equal(removeUse(SHOP, 'web', 'main'), SHOP);
  assert.equal(removeUse(SHOP, 'web', 'never-existed'), SHOP);
  const text = rep(SHOP, '      uses: [api]\n', '');
  assert.equal(removeUse(text, 'web', 'api'), text);
  const once = removeUse(SHOP, 'web', 'api');
  assert.equal(removeUse(once, 'web', 'api'), once);
});

test('removeUse can drop a name that is no longer a resource', () => {
  const text = rep(SHOP, 'uses: [api]', 'uses: [api, ghost]');
  assert.equal(removeUse(text, 'web', 'ghost'), SHOP);
});

test('removeUse refuses unknown and wrong-kind sources', () => {
  throwsMsg(() => removeUse(SHOP, 'nope', 'api'), /no service, job or database named "nope"/);
  throwsMsg(() => removeUse(SHOP, 'main', 'api'), /databases\.main is a database/);
});

test('addUse then removeUse gives back the original text', () => {
  for (const [text, from, to] of [
    [SHOP, 'web', 'main'],
    [SHOP, 'api', 'web'],
    [COMMENTED, 'web', 'cache'],
    [COMMENTED, 'cache', 'main'],
    [crlf(SHOP), 'migrate', 'api'],
  ]) {
    assert.equal(removeUse(addUse(text, from, to), from, to), text);
  }
});

// ---------------------------------------------------------------------------
// setField
// ---------------------------------------------------------------------------

test('setField replaces a value and keeps the trailing comment', () => {
  assert.equal(
    setField(SHOP, 'web', 'image', 'ghcr.io/acme/web:v2'),
    rep(SHOP, 'image: ghcr.io/acme/web:v1   # comment', 'image: ghcr.io/acme/web:v2   # comment'),
  );
});

test('setField writes numbers and booleans as such', () => {
  assert.equal(setField(SHOP, 'web', 'replicas', 5), rep(SHOP, 'replicas: 2', 'replicas: 5'));
  assert.equal(setField(SHOP, 'web', 'resources.cpu', 1.5), rep(SHOP, 'cpu: 0.2', 'cpu: 1.5'));
  assert.equal(setField(SHOP, 'api', 'public', true), rep(SHOP, '        - main\n', '        - main\n      public: true\n'));
  const pub = setField(SHOP, 'api', 'public', true);
  assert.equal(setField(pub, 'api', 'public', false), rep(pub, 'public: true', 'public: false'));
});

test('setField adds a new key after the last field of the resource', () => {
  assert.equal(setField(SHOP, 'main', 'version', '17'), SHOP + '      version: "17"\n');
  assert.equal(setField(SHOP, 'web', 'public', true), rep(SHOP, '      uses: [api]\n', '      uses: [api]\n      public: true\n'));
});

test('setField adds a nested key to an existing parent', () => {
  assert.equal(setField(SHOP, 'web', 'resources.cpuLimit', 2), rep(SHOP, '        memory: 128Mi\n', '        memory: 128Mi\n        cpuLimit: 2\n'));
});

test('setField creates the parent mapping when it is missing', () => {
  assert.equal(
    setField(SHOP, 'api', 'resources.memory', '512Mi'),
    rep(SHOP, '        - main\n', '        - main\n      resources:\n        memory: 512Mi\n'),
  );
  assert.equal(setField(SHOP, 'main', 'resources.cpu', 0.5), SHOP + '      resources:\n        cpu: 0.5\n');
  assert.equal(setField(SHOP, 'main', 'a.b.c', 'x'), SHOP + '      a:\n        b:\n          c: x\n');
});

test('setField fills a parent key that has nothing under it', () => {
  const text = rep(SHOP, '      resources:\n        cpu: 0.2\n        memory: 128Mi\n', '      resources:  # defaults\n');
  assert.equal(setField(text, 'web', 'resources.cpu', 1), rep(text, '      resources:  # defaults\n', '      resources:  # defaults\n        cpu: 1\n'));
});

test('setField with null removes the key', () => {
  assert.equal(setField(SHOP, 'web', 'host', null), rep(SHOP, '      host: shop.example.com\n', ''));
  assert.equal(setField(SHOP, 'web', 'replicas', undefined), rep(SHOP, '      replicas: 2\n', ''));
  assert.equal(setField(SHOP, 'web', 'resources.cpu', null), rep(SHOP, '        cpu: 0.2\n', ''));
});

test('setField removes a parent mapping that becomes empty', () => {
  const one = setField(SHOP, 'web', 'resources.cpu', null);
  assert.equal(setField(one, 'web', 'resources.memory', null), rep(SHOP, '      resources:\n        cpu: 0.2\n        memory: 128Mi\n', ''));
  const deep = setField(SHOP, 'main', 'a.b.c', 'x');
  assert.equal(setField(deep, 'main', 'a.b.c', null), SHOP);
});

test('setField with null can remove a whole mapping or list', () => {
  assert.equal(setField(SHOP, 'web', 'resources', null), rep(SHOP, '      resources:\n        cpu: 0.2\n        memory: 128Mi\n', ''));
  assert.equal(setField(SHOP, 'api', 'uses', null), rep(SHOP, '      uses:\n        - main\n', ''));
});

test('setField removing something absent changes nothing', () => {
  assert.equal(setField(SHOP, 'api', 'host', null), SHOP);
  assert.equal(setField(SHOP, 'api', 'resources.cpu', null), SHOP);
  assert.equal(setField(SHOP, 'web', 'resources.cpuLimit', undefined), SHOP);
  const once = setField(SHOP, 'web', 'host', null);
  assert.equal(setField(once, 'web', 'host', null), once);
});

test('setField leaves the line alone when the value is already that', () => {
  assert.equal(setField(COMMENTED, 'web', 'image', 'ghcr.io/acme/web:v1'), COMMENTED);
  assert.equal(setField(COMMENTED, 'api', 'image', 'ghcr.io/acme/api:v1'), COMMENTED);
  assert.equal(setField(SHOP, 'web', 'replicas', 2), SHOP);
  assert.equal(setField(SHOP, 'web', 'resources.cpu', 0.2), SHOP);
  const text = rep(SHOP, 'cpu: 0.2', 'cpu: 0.20');
  assert.equal(setField(text, 'web', 'resources.cpu', 0.2), text);
});

test('setField replaces quoted values, comment kept, quotes not confused with comments', () => {
  assert.equal(
    setField(COMMENTED, 'api', 'image', 'ghcr.io/acme/api:v2'),
    rep(COMMENTED, 'image: "ghcr.io/acme/api:v1" # pinned', 'image: ghcr.io/acme/api:v2 # pinned'),
  );
  const text = rep(SHOP, 'host: shop.example.com', 'host: "a # not a comment"   # a comment');
  assert.equal(setField(text, 'web', 'host', 'b.example.com'), rep(text, '"a # not a comment"', 'b.example.com'));
  const single = rep(SHOP, 'host: shop.example.com', "host: 'it''s # here' # c");
  assert.equal(setField(single, 'web', 'host', 'x.example.com'), rep(single, "'it''s # here'", 'x.example.com'));
});

test('setField treats # as a comment only after whitespace', () => {
  const text = rep(SHOP, 'host: shop.example.com', "host: don't#stop # really");
  assert.equal(setField(text, 'web', 'host', 'x.example.com'), rep(text, "don't#stop", 'x.example.com'));
  const mid = rep(SHOP, 'host: shop.example.com', 'host: say "hi" # greeting');
  assert.equal(setField(mid, 'web', 'host', 'x.example.com'), rep(mid, 'say "hi"', 'x.example.com'));
});

test('setField gives a value to a key that had none', () => {
  const text = rep(SHOP, 'host: shop.example.com', 'host:');
  assert.equal(setField(text, 'web', 'host', 'x.example.com'), rep(text, 'host:', 'host: x.example.com'));
  const commented = rep(SHOP, 'host: shop.example.com', 'host:   # later');
  assert.equal(setField(commented, 'web', 'host', 'x.example.com'), rep(commented, 'host:   # later', 'host: x.example.com   # later'));
});

test('setField quotes strings that would be misread and leaves safe ones plain', () => {
  const cases = [
    ['', '""'],
    [' padded', '" padded"'],
    ['padded ', '"padded "'],
    ['true', '"true"'],
    ['False', '"False"'],
    ['no', '"no"'],
    ['Yes', '"Yes"'],
    ['on', '"on"'],
    ['null', '"null"'],
    ['~', '"~"'],
    ['17', '"17"'],
    ['1.5', '"1.5"'],
    ['-3', '"-3"'],
    ['0x1f', '"0x1f"'],
    ['1e3', '"1e3"'],
    ['.5', '".5"'],
    ['1_000', '"1_000"'],
    ['.inf', '".inf"'],
    ['12:30', '"12:30"'],
    ['2026-01-02', '"2026-01-02"'],
    ['a: b', '"a: b"'],
    ['a #b', '"a #b"'],
    ['ends:', '"ends:"'],
    ['!tag', '"!tag"'],
    ['&anchor', '"&anchor"'],
    ['*alias', '"*alias"'],
    ['-c', '"-c"'],
    ['? q', '"? q"'],
    ['[a]', '"[a]"'],
    [']', '"]"'],
    ['{a}', '"{a}"'],
    ['}', '"}"'],
    ['|', '"|"'],
    ['>', '">"'],
    ['@home', '"@home"'],
    ['`cmd`', '"`cmd`"'],
    ['"quoted"', '"\\"quoted\\""'],
    ["'single'", '"\'single\'"'],
    ['%percent', '"%percent"'],
    ['#hash', '"#hash"'],
    [',comma', '",comma"'],
    ['two\nlines', '"two\\nlines"'],
    ['tab\there', '"tab\\there"'],
    ['back\\slash', 'back\\slash'],
    ['C:\\dir', 'C:\\dir'],
    ['shop.example.com', 'shop.example.com'],
    ['ghcr.io/acme/web:v1.2.3', 'ghcr.io/acme/web:v1.2.3'],
    ['128Mi', '128Mi'],
    ['1.2.3', '1.2.3'],
    ['v1', 'v1'],
    ['a#b', 'a#b'],
    ['a:b', 'a:b'],
    ["it's", "it's"],
    ['12 potatoes', '12 potatoes'],
    ['näive ünïcode', 'näive ünïcode'],
    ['trueish', 'trueish'],
    ['nothing', 'nothing'],
  ];
  const texts = [];
  for (const [value, written] of cases) {
    const out = setField(SHOP, 'web', 'host', value);
    assert.equal(out, rep(SHOP, 'host: shop.example.com', `host: ${written}`), JSON.stringify(value));
    texts.push(out);
  }
  if (RUBY) {
    // A real parser reads every one of them back as the same string.
    parseAll(texts).forEach((doc, i) => assert.strictEqual(doc.spec.services.web.host, cases[i][0]));
  }
});

test('setField works in CRLF and 4-space files', () => {
  const text = crlf(wide(SHOP));
  assert.equal(setField(text, 'web', 'replicas', 3), rep(text, 'replicas: 2', 'replicas: 3'));
  assert.equal(
    setField(text, 'api', 'resources.cpu', 1),
    rep(text, '                - main\r\n', '                - main\r\n            resources:\r\n                cpu: 1\r\n'),
  );
  assert.equal(setField(text, 'web', 'host', null), rep(text, '            host: shop.example.com\r\n', ''));
});

test('setField refuses values it cannot replace on one line', () => {
  const mk = (field) => HEAD + `  services:\n    a:\n      ${field}\n      image: x\n`;
  throwsMsg(() => setField(mk('host: |\n        a\n        b'), 'a', 'host', 'x'), /services\.a\.host is a multi-line block \(\| or >\); edit the text instead/);
  throwsMsg(() => setField(mk('host: >-\n        a'), 'a', 'host', 'x'), /services\.a\.host is a multi-line block/);
  throwsMsg(() => setField(mk('host: "a\n        b"'), 'a', 'host', 'x'), /services\.a\.host spans several lines/);
  throwsMsg(() => setField(mk('host: a\n        b'), 'a', 'host', 'x'), /services\.a\.host spans several lines/);
  throwsMsg(() => setField(mk('host: [a]'), 'a', 'host', 'x'), /services\.a\.host is a list or mapping, not a single value/);
  throwsMsg(() => setField(mk('host:\n        - a'), 'a', 'host', 'x'), /services\.a\.host is a list or mapping/);
  throwsMsg(() => setField(mk('host:\n        a: b'), 'a', 'host', 'x'), /services\.a\.host is a list or mapping/);
  throwsMsg(() => setField(mk('host: *h'), 'a', 'host', 'x'), /services\.a\.host uses a YAML anchor or alias/);
  throwsMsg(() => setField(mk('host: &h a.example.com'), 'a', 'host', 'x'), /services\.a\.host uses a YAML anchor or alias/);
  throwsMsg(() => setField(mk('host: !!str 5'), 'a', 'host', 'x'), /services\.a\.host has a YAML tag/);
  throwsMsg(() => setField(mk('host: a\n      host: b'), 'a', 'host', 'x'), /services\.a\.host appears more than once/);
  throwsMsg(() => setField(mk('host: &h a.example.com'), 'a', 'host', null), /services\.a\.host defines a YAML anchor/);
});

test('setField refuses parents it cannot edit line by line', () => {
  const mk = (field) => HEAD + `  services:\n    a:\n      image: x\n      ${field}\n`;
  throwsMsg(() => setField(mk('resources: {cpu: 1}'), 'a', 'resources.cpu', 2), /^services\.a\.resources is written on one line; edit the text instead$/);
  throwsMsg(() => setField(mk('resources: *small'), 'a', 'resources.cpu', 2), /services\.a\.resources uses a YAML anchor or alias/);
  throwsMsg(() => setField(mk('resources: 5'), 'a', 'resources.cpu', 2), /services\.a\.resources is not written as an indented block/);
  throwsMsg(() => setField(mk('resources:\n        <<: *small'), 'a', 'resources.cpu', 2), /services\.a\.resources uses a YAML merge key/);
  throwsMsg(() => setField(mk('resources:\n        - cpu'), 'a', 'resources.cpu', 2), /services\.a\.resources is not a plain mapping/);
  throwsMsg(() => setField(mk('resources:\n      - cpu'), 'a', 'resources.cpu', 2), /services\.a\.resources is not a plain mapping/);
  const flow = HEAD + '  services:\n    a: {image: x}\n';
  throwsMsg(() => setField(flow, 'a', 'image', 'y'), /^services\.a is written on one line; edit the text instead$/);
});

test('setField refuses bad paths, values and names', () => {
  throwsMsg(() => setField(SHOP, 'web', '', 1), /field path is required/);
  throwsMsg(() => setField(SHOP, 'web', 'a..b', 1), /not a field path/);
  throwsMsg(() => setField(SHOP, 'web', 'env.A B', 1), /not a field path/);
  throwsMsg(() => setField(SHOP, 'web', 'port', NaN), /port must be a finite number/);
  throwsMsg(() => setField(SHOP, 'web', 'port', { a: 1 }), /port must be a string, a number or true\/false/);
  throwsMsg(() => setField(SHOP, 'nope', 'port', 1), /no service, job or database named "nope"/);
});

test('setField leaves block scalars and odd lines elsewhere untouched', () => {
  const text = HEAD + '  services:\n    a:\n      image: x\n      command:\n        - sh\n        - |\n          port: 1\n          # not yaml: [\n      port: 80\n    b: &b {image: y}\n    c: *b\n';
  assert.equal(setField(text, 'a', 'port', 81), rep(text, '      port: 80\n', '      port: 81\n'));
});

// ---------------------------------------------------------------------------
// renameResource
// ---------------------------------------------------------------------------

test('renameResource renames the key and flow and block references', () => {
  let want = rep(SHOP, '    main:\n', '    primary:\n');
  want = rep(want, '        - main\n', '        - primary\n');
  want = rep(want, 'uses: [main]', 'uses: [primary]');
  assert.equal(renameResource(SHOP, 'main', 'primary'), want);
});

test('renameResource keeps comments, spacing and other names', () => {
  let want = rep(COMMENTED, '    api:\n', '    backend:\n');
  want = rep(want, 'uses: [ api, main ]   # in this order', 'uses: [ backend, main ]   # in this order');
  assert.equal(renameResource(COMMENTED, 'api', 'backend'), want);
  let other = rep(COMMENTED, '    main:\n', '    pg:\n');
  other = rep(other, 'uses: [ api, main ]', 'uses: [ api, pg ]');
  other = rep(other, '      - main   # the only database\n', '      - pg   # the only database\n');
  assert.equal(renameResource(COMMENTED, 'main', 'pg'), other);
});

test('renameResource reads quoted keys and references, writes plain names', () => {
  const text = HEAD + '  services:\n    "a" :  # spaced\n      image: x\n    b:\n      image: y\n      uses: ["a", c]\n    c: {image: z}\n';
  assert.equal(renameResource(text, 'a', 'front'), HEAD + '  services:\n    front :  # spaced\n      image: x\n    b:\n      image: y\n      uses: [front, c]\n    c: {image: z}\n');
  assert.equal(renameResource(text, 'c', 'cache'), rep(rep(text, '    c: {image: z}', '    cache: {image: z}'), '["a", c]', '["a", cache]'));
});

test('renameResource quotes a new name that YAML would misread', () => {
  let want = rep(SHOP, '    api:\n', '    "on":\n');
  want = rep(want, 'uses: [api]', 'uses: ["on"]');
  assert.equal(renameResource(SHOP, 'api', 'on'), want);
});

test('renameResource to the same name changes nothing', () => {
  assert.equal(renameResource(SHOP, 'web', 'web'), SHOP);
});

test('renameResource refuses unknown, taken and invalid names', () => {
  throwsMsg(() => renameResource(SHOP, 'nope', 'x'), /no service, job or database named "nope"/);
  throwsMsg(() => renameResource(SHOP, 'web', 'main'), /databases\.main already exists/);
  throwsMsg(() => renameResource(SHOP, 'web', 'Web'), /"Web" is not a valid name/);
  throwsMsg(() => renameResource(SHOP, 'web', 'a'.repeat(31)), /not a valid name/);
});

test('renameResource refuses when a reference is somewhere it cannot edit', () => {
  const flow = HEAD + '  services:\n    a: {image: x, uses: [b]}\n    b:\n      image: y\n';
  throwsMsg(() => renameResource(flow, 'b', 'c'), /services\.a is written on one line and refers to "b"/);
  const multi = HEAD + '  services:\n    a:\n      image: x\n      uses: [b,\n        c]\n    b:\n      image: y\n    c:\n      image: z\n    d:\n      image: w\n';
  throwsMsg(() => renameResource(multi, 'b', 'e'), /services\.a\.uses spans several lines/);
  // A list it cannot edit that does not mention the name is not in the way.
  assert.equal(renameResource(multi, 'd', 'e'), rep(multi, '    d:\n', '    e:\n'));
  const anchored = HEAD + '  services:\n    a: &a\n      image: x\n';
  throwsMsg(() => renameResource(anchored, 'a', 'b'), /services\.a uses a YAML anchor or alias/);
});

test('renameResource there and back gives the original text', () => {
  for (const text of [SHOP, crlf(SHOP), wide(SHOP)]) {
    assert.equal(renameResource(renameResource(text, 'main', 'primary'), 'primary', 'main'), text);
  }
});

// ---------------------------------------------------------------------------
// resourceRange, listResources
// ---------------------------------------------------------------------------

test('resourceRange gives kind and 0-based line range, end exclusive', () => {
  assert.deepEqual(resourceRange(SHOP, 'web'), { kind: 'service', start: 8, end: 17 });
  assert.deepEqual(resourceRange(SHOP, 'api'), { kind: 'service', start: 17, end: 22 });
  assert.deepEqual(resourceRange(SHOP, 'migrate'), { kind: 'job', start: 23, end: 28 });
  assert.deepEqual(resourceRange(SHOP, 'main'), { kind: 'database', start: 29, end: 32 });
  assert.deepEqual(resourceRange(crlf(SHOP), 'main'), { kind: 'database', start: 29, end: 32 });
});

test('resourceRange stops before blank lines and the next block\'s comments', () => {
  const lines = COMMENTED.split('\n');
  const web = resourceRange(COMMENTED, 'web');
  assert.equal(lines[web.start], '    web:');
  assert.equal(lines[web.end - 1], '      replicas: 2');
  const api = resourceRange(COMMENTED, 'api');
  assert.equal(lines[api.start], '    api:');
  assert.equal(lines[api.end - 1], '      - cache');
  const main = resourceRange(COMMENTED, 'main');
  assert.equal(lines[main.end - 1], '      storage: 1Gi');
});

test('resourceRange is null for unknown names and unreadable input', () => {
  assert.equal(resourceRange(SHOP, 'nope'), null);
  assert.equal(resourceRange(SHOP, 'spec'), null);
  assert.equal(resourceRange(SHOP, 'image'), null);
  assert.equal(resourceRange('', 'web'), null);
  assert.equal(resourceRange(undefined, 'web'), null);
});

test('listResources lists every resource with its uses, in document order', () => {
  assert.deepEqual(listNames(SHOP), [
    { kind: 'service', name: 'web', uses: ['api'] },
    { kind: 'service', name: 'api', uses: ['main'] },
    { kind: 'job', name: 'migrate', uses: ['main'] },
    { kind: 'database', name: 'main', uses: [] },
  ]);
  assert.deepEqual(listNames(COMMENTED), [
    { kind: 'service', name: 'web', uses: ['api', 'main'] },
    { kind: 'service', name: 'api', uses: ['main', 'cache'] },
    { kind: 'service', name: 'cache', uses: [] },
    { kind: 'database', name: 'main', uses: [] },
  ]);
  assert.deepEqual(listResources(crlf(wide(SHOP))), listResources(SHOP));
});

test('listResources reads quoted keys and one-line resources as well as it can', () => {
  const text = HEAD + '  services:\n    "a":\n      image: x\n      uses: ["b", \'c\']\n    b: {image: y, uses: [c, "a"]}\n    c: {image: z}\n';
  assert.deepEqual(listNames(text), [
    { kind: 'service', name: 'a', uses: ['b', 'c'] },
    { kind: 'service', name: 'b', uses: ['c', 'a'] },
    { kind: 'service', name: 'c', uses: [] },
  ]);
});

test('listResources never throws', () => {
  const junk = [
    '',
    '\n\n',
    'spec',
    'spec:',
    'spec: {services: {a: {image: x}}}',
    'spec:\n\tservices:\n\t\ta:\n',
    'spec:\n  services: [a, b]\n',
    'spec:\n  services:\n    a:\n      uses: [b,\n    b:\n      uses: *x\n',
    '---\nspec:\n  services:\n    a: 1\n---\nspec: 2\n',
    '"unterminated\n  : [\n',
    '\ufeffspec:\n  jobs:\n    j:\n      image: x\n',
    ': : :\n- - -\n? ?\n',
    'spec:\n  services:\n      deep:\n    shallow:\n  jobs:\n',
    '\u0000\u0001\r\r\n\r',
    'a'.repeat(100000),
    ('spec:\n' + '  services:\n'.repeat(2000)),
  ];
  for (const text of junk) assert.ok(Array.isArray(listResources(text)), JSON.stringify(text.slice(0, 40)));
  for (const text of [null, undefined, 5, {}, []]) assert.deepEqual(listNames(text), []);
  assert.deepEqual(listNames('spec:\n  services:\n    a:\n      uses: [b,\n    b:\n      uses: *x\n'), [
    { kind: 'service', name: 'a', uses: [] },
    { kind: 'service', name: 'b', uses: [] },
  ]);
  assert.deepEqual(listNames('\ufeffspec:\n  jobs:\n    j:\n      image: x\n'), [{ kind: 'job', name: 'j', uses: [] }]);
});

// ---------------------------------------------------------------------------
// Whole-document refusals
// ---------------------------------------------------------------------------

test('every edit refuses tabs used for indentation', () => {
  const text = HEAD + '  services:\n    a:\n\t  image: x\n';
  for (const fn of [
    () => addService(text, 'b', { image: 'y' }),
    () => setField(text, 'a', 'port', 1),
    () => removeResource(text, 'a'),
    () => renameResource(text, 'a', 'b'),
  ]) {
    throwsMsg(fn, /line 9 is indented with a tab; use spaces/);
  }
  // A tab inside a block scalar or after the indentation is nobody's business.
  const fine = HEAD + '  services:\n    a:\n      command:\n        - |\n          if x; then\n          \techo y\n          fi\n      image: x\t# tab before comment\n';
  assert.equal(setField(fine, 'a', 'image', 'z'), rep(fine, 'image: x\t#', 'image: z\t#'));
});

test('every edit refuses a file with several documents', () => {
  const text = SHOP + '---\n' + SHOP;
  throwsMsg(() => addService(text, 'b', { image: 'y' }), /more than one YAML document/);
  throwsMsg(() => setField(text, 'web', 'port', 1), /more than one YAML document/);
  throwsMsg(() => addUse('---\n---\n' + SHOP, 'web', 'main'), /more than one YAML document/);
  throwsMsg(() => addUse(SHOP + '...\nmore: 1\n', 'web', 'main'), /more than one YAML document/);
});

test('a single leading --- and a directive are fine', () => {
  const text = '%YAML 1.2\n---\n' + SHOP;
  assert.equal(setField(text, 'web', 'port', 81), '%YAML 1.2\n---\n' + rep(SHOP, 'port: 8080', 'port: 81'));
  assert.deepEqual(listResources(text), listResources(SHOP));
});

test('every edit refuses duplicated names and sections', () => {
  const dupName = SHOP + '    web:\n      engine: postgres\n      storage: 1Gi\n';
  throwsMsg(() => setField(dupName, 'api', 'port', 1), /"web" is defined more than once \(services\.web and databases\.web\); edit the text instead/);
  throwsMsg(() => removeResource(dupName, 'web'), /"web" is defined more than once/);
  const dupSection = SHOP + '  services:\n    other:\n      image: x\n';
  throwsMsg(() => addUse(dupSection, 'web', 'main'), /spec\.services appears more than once/);
  throwsMsg(() => addService(SHOP + 'spec:\n  zone: x\n', 'a', { image: 'x' }), /"spec:" appears more than once/);
});

test('a name inside a one-line section is reported as such, not as missing', () => {
  const text = HEAD + '  services: {web: {image: x}}\n  databases:\n    main:\n      engine: postgres\n      storage: 1Gi\n';
  throwsMsg(() => setField(text, 'web', 'port', 1), /spec\.services is written on one line; edit the text instead/);
  // Resources in block sections of the same file stay editable.
  assert.equal(setField(text, 'main', 'storage', '2Gi'), rep(text, 'storage: 1Gi', 'storage: 2Gi'));
});

test('a byte order mark is kept', () => {
  const text = '\ufeff' + SHOP;
  assert.equal(setField(text, 'web', 'port', 81), '\ufeff' + rep(SHOP, 'port: 8080', 'port: 81'));
});

test('functions throw only plain Errors on hostile input', () => {
  const inputs = ['', 'spec:', 'spec:\n\t- x', ': : :', 'spec:\n  services:\n    a: [', null, undefined, 7, {}, SHOP + '---\n'];
  const calls = [
    (t) => addService(t, 'x', { image: 'i' }),
    (t) => addDatabase(t, 'x', { storage: '1Gi' }),
    (t) => addJob(t, 'x', { image: 'i' }),
    (t) => removeResource(t, 'a'),
    (t) => addUse(t, 'a', 'b'),
    (t) => removeUse(t, 'a', 'b'),
    (t) => setField(t, 'a', 'image', 'i'),
    (t) => renameResource(t, 'a', 'b'),
  ];
  for (const t of inputs) {
    for (const call of calls) {
      try {
        const out = call(t);
        assert.equal(typeof out, 'string');
      } catch (err) {
        assert.equal(Object.getPrototypeOf(err), Error.prototype, String(err && err.stack));
        assert.ok(err.message.length > 0 && err.message.length < 200);
      }
    }
  }
});

// ---------------------------------------------------------------------------
// The real specs
// ---------------------------------------------------------------------------

const REAL = readdirSync(SPECS_DIR)
  .filter((f) => f.endsWith('.yaml'))
  .sort()
  .map((f) => ({ name: f, text: readFileSync(path.join(SPECS_DIR, f), 'utf8') }));

test('the real specs are found', () => {
  for (const f of ['demo-shop.yaml', 'mesh-shop.yaml', 'db-notes.yaml']) assert.ok(REAL.some((r) => r.name === f), f);
});

// A copy of dev/specs/demo-shop.yaml as it was when this was written. The
// file itself keeps changing, so exact expectations are pinned to the copy;
// the live files are exercised by the random-edit tests below.
const DEMO = `apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop
spec:
  zone: dev-1
  secrets: [SESSION_KEY]
  services:
    web:
      image: docker.io/library/busybox:1.36
      command:
        - sh
        - -c
        - echo "shop front" > /tmp/index.html; exec httpd -f -v -p 8080 -h /tmp
      port: 8080
      replicas: 2
      # Reachable from the internet under a hostname of the platform and one of our own.
      public: true
      host: shop.example.com
      health:
        path: /index.html
      resources:
        cpu: 0.2
        memory: 128Mi
      uses: [api]
    api:
      image: docker.io/library/busybox:1.36
      command:
        - sh
        - -c
        - echo "shop api" > /tmp/index.html; exec httpd -f -v -p 9000 -h /tmp
      port: 9000
      resources:
        cpu: 0.5
        memory: 256Mi
      uses: [main]
    worker:
      # The PostgreSQL image, only because it contains psql.
      image: docker.io/library/postgres:17
      command:
        - bash
        - -c
        - |
          while true; do
            echo "placed order $(psql "$DATABASE_URL" -Atc 'insert into orders default values returning id')"
            sleep 3
          done
      resources:
        cpu: 0.2
        memory: 256Mi
      # The database on the port a PostgreSQL client expects, on the worker's own localhost.
      uses:
        main: 5432
  jobs:
    # Runs to the end before every deploy. If it fails, nothing is replaced.
    migrate:
      image: docker.io/library/postgres:17
      run: beforeDeploy
      command:
        - bash
        - -c
        - |
          psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -c "create table if not exists orders (id serial primary key, placed timestamptz default now())"
          echo "schema is up to date"
      uses: [main]
  databases:
    main:
      engine: postgres
      storage: 500Mi
      resources:
        cpu: 0.5
        memory: 512Mi
`;

test('demo-shop copy: exact edits around block scalars, comments and a ports mapping', () => {
  const text = DEMO;
  assert.deepEqual(listResources(text), [
    { kind: 'service', name: 'web', uses: ['api'], ports: { api: 10000 } },
    { kind: 'service', name: 'api', uses: ['main'], ports: { main: 10000 } },
    { kind: 'service', name: 'worker', uses: ['main'], ports: { main: 5432 } },
    { kind: 'job', name: 'migrate', uses: ['main'], ports: { main: 10000 } },
    { kind: 'database', name: 'main', uses: [], ports: {} },
  ]);
  assert.deepEqual(usesOf(text, 'worker'), [{ name: 'main', port: 5432, explicit: true }]);
  assert.equal(setField(text, 'worker', 'image', 'docker.io/library/postgres:18'), rep(text, '      # The PostgreSQL image, only because it contains psql.\n      image: docker.io/library/postgres:17\n', '      # The PostgreSQL image, only because it contains psql.\n      image: docker.io/library/postgres:18\n'));
  assert.equal(addUse(text, 'worker', 'api'), rep(text, '        main: 5432\n', '        main: 5432\n        api: 10000\n'));
  assert.equal(setUsePort(text, 'worker', 'main', 15432), rep(text, '        main: 5432\n', '        main: 15432\n'));
  assert.equal(addUse(text, 'migrate', 'api', 9000), rep(text, '          echo "schema is up to date"\n      uses: [main]\n', '          echo "schema is up to date"\n      uses:\n        main: 10000\n        api: 9000\n'));
  assert.equal(addService(text, 'cron', { image: 'x' }), rep(text, '  jobs:\n', '    cron:\n      image: x\n  jobs:\n'));
  const lines = text.split('\n');
  const range = resourceRange(text, 'worker');
  assert.equal(lines[range.start], '    worker:');
  assert.equal(lines[range.end], '  jobs:');
  assert.equal(removeResource(text, 'worker'), lines.slice(0, range.start).concat(lines.slice(range.end)).join('\n'));
  // The job's comment sits directly above its key and goes with it; so does the emptied section.
  const noJob = removeResource(text, 'migrate');
  assert.equal(noJob.includes('jobs:'), false);
  assert.equal(noJob.includes('Runs to the end'), false);
  assert.equal(noJob.includes('        main: 5432\n  databases:\n'), true);
});

test('the live demo-shop.yaml can be read and edited', () => {
  const text = REAL.find((r) => r.name === 'demo-shop.yaml').text;
  const listed = listResources(text);
  assert.ok(listed.length > 0);
  for (const r of listed) {
    const range = resourceRange(text, r.name);
    assert.ok(range && range.kind === r.kind);
    assert.deepEqual(usesOf(text, r.name).map((u) => u.name), r.uses);
  }
  const added = addService(text, 'zz-new', { image: 'x:1' });
  assert.equal(removeResource(added, 'zz-new'), text);
});

test('db-notes.yaml: sections in another order', () => {
  const text = REAL.find((r) => r.name === 'db-notes.yaml').text;
  assert.equal(addDatabase(text, 'audit', { storage: '1Gi' }), rep(text, '  services:\n', '    audit:\n      engine: postgres\n      storage: 1Gi\n  services:\n'));
  assert.equal(addJob(text, 'seed', { image: 'x' }), text + '  jobs:\n    seed:\n      image: x\n');
  const gone = removeResource(text, 'main');
  assert.equal(gone.includes('databases:'), false);
  assert.equal(gone.includes('uses:'), false);
  assert.equal(gone.endsWith('          done\n'), true);
});

// ---------------------------------------------------------------------------
// Property-style check: random edit sequences against a real YAML parser
// ---------------------------------------------------------------------------

function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const TRICKY = ['x.example.com', 'ghcr.io/acme/web:v2', 'yes', '1.5', 'a: b', 'x #y', ' padded', '"q"', "it's", '2024-01-01', '0x1f', 'null', '~', 'C:\\path', 'tab\there', 'ünï', '128Mi', '17', '-c', 'a#b', 'on', '[x]', 'k: ', '#'];
const SERVICE_FIELDS = [
  ['image', 's'],
  ['host', 's'],
  ['replicas', 'n'],
  ['port', 'n'],
  ['public', 'b'],
  ['resources.cpu', 'f'],
  ['resources.memory', 's'],
  ['resources.cpuLimit', 'f'],
];
const JOB_FIELDS = [
  ['image', 's'],
  ['run', 'run'],
  ['resources.memory', 's'],
];
const DB_FIELDS = [
  ['storage', 's'],
  ['version', 's'],
  ['resources.cpu', 'f'],
  ['resources.memory', 's'],
];
const REQUIRED = new Set(['image', 'storage']);

// `uses` in the expected structure is a list of names or a mapping name -> port.
const useNames = (u) => (Array.isArray(u) ? u : Object.keys(u || {}));
const usePorts = (u) => (Array.isArray(u) ? Object.fromEntries(u.map((n, i) => [n, 10000 + i])) : { ...(u || {}) });
function dropUse(r, name) {
  if (!r || !r.uses || !useNames(r.uses).includes(name)) return;
  if (Array.isArray(r.uses)) r.uses = r.uses.filter((x) => x !== name);
  else delete r.uses[name];
  if (useNames(r.uses).length === 0) delete r.uses;
}
function renameUse(r, name, to) {
  if (!r || !r.uses) return;
  if (Array.isArray(r.uses)) r.uses = r.uses.map((x) => (x === name ? to : x));
  else r.uses = Object.fromEntries(Object.entries(r.uses).map(([k, v]) => [k === name ? to : k, v]));
}
const PORTS = [80, 5432, 8080, 10000, 10001, 10002, 10003, 20000, 65535];

/** Picks the next edit for the current structure. Returns { run(text), mirror(obj) }. */
function nextOp(obj, rand, counter) {
  const pick = (list) => list[Math.floor(rand() * list.length)];
  const spec = obj.spec;
  const names = (sec) => Object.keys(spec[sec] || {});
  const services = names('services');
  const jobs = names('jobs');
  const dbs = names('databases');
  const all = [...services, ...jobs, ...dbs];
  const users = [...services, ...jobs];
  const targets = [...services, ...dbs];
  const sectionOf = (n) => (services.includes(n) ? 'services' : jobs.includes(n) ? 'jobs' : 'databases');
  const fresh = (prefix) => `${prefix}-${counter.n++}`;

  for (let attempt = 0; attempt < 50; attempt++) {
    const roll = rand();
    if (roll < 0.1) {
      const name = fresh('svc');
      const o = { image: pick(TRICKY.filter((s) => s.trim() !== '')) };
      const want = { image: o.image };
      if (rand() < 0.5) want.port = o.port = 1 + Math.floor(rand() * 65535);
      if (rand() < 0.5) want.replicas = o.replicas = Math.floor(rand() * 5);
      if (rand() < 0.5) (want.resources ??= {}).cpu = o.cpu = pick([0.1, 0.25, 1, 2]);
      if (rand() < 0.5) (want.resources ??= {}).memory = o.memory = pick(['128Mi', '1Gi']);
      return {
        desc: `addService ${name} ${JSON.stringify(o)}`,
        run: (t) => addService(t, name, o),
        mirror: () => ((spec.services ??= {})[name] = want),
      };
    }
    if (roll < 0.16) {
      const name = fresh('db');
      const o = { storage: pick(['1Gi', '500Mi']) };
      const want = { engine: 'postgres', storage: o.storage };
      if (rand() < 0.5) want.version = o.version = pick(['16', '17', '17.2']);
      return {
        desc: `addDatabase ${name}`,
        run: (t) => addDatabase(t, name, o),
        mirror: () => ((spec.databases ??= {})[name] = want),
      };
    }
    if (roll < 0.22) {
      const name = fresh('job');
      const o = { image: 'ghcr.io/acme/tool:v1' };
      const want = { image: o.image };
      if (rand() < 0.6) want.command = o.command = pick([['./migrate'], ['sh', '-c', 'echo "a: b" # c'], ['true']]);
      if (rand() < 0.6) want.run = o.run = pick(['manual', 'beforeDeploy']);
      return { desc: `addJob ${name}`, run: (t) => addJob(t, name, o), mirror: () => ((spec.jobs ??= {})[name] = want) };
    }
    if (roll < 0.32 && all.length > 1) {
      const name = pick(all);
      return {
        desc: `removeResource ${name}`,
        run: (t) => removeResource(t, name),
        mirror: () => {
          const sec = sectionOf(name);
          delete spec[sec][name];
          if (Object.keys(spec[sec]).length === 0) delete spec[sec];
          for (const u of users) {
            const r = (spec.services || {})[u] || (spec.jobs || {})[u];
            dropUse(r, name);
          }
          if (spec.logs && spec.logs.loki === name) {
            delete spec.logs.loki;
            if (Object.keys(spec.logs).length === 0) delete spec.logs;
          }
          if (spec.logs && spec.logs.victoriaLogs === name) {
            delete spec.logs.victoriaLogs;
            if (Object.keys(spec.logs).length === 0) delete spec.logs;
          }
        },
      };
    }
    if (roll < 0.42 && users.length && targets.length > 1) {
      const from = pick(users);
      const to = pick(targets.filter((t) => t !== from));
      if (!to) continue;
      return {
        desc: `addUse ${from} -> ${to}`,
        run: (t) => addUse(t, from, to),
        mirror: () => {
          const r = spec[sectionOf(from)][from];
          if (useNames(r.uses).includes(to)) return;
          if (Array.isArray(r.uses) || !r.uses) {
            r.uses = [...(r.uses || []), to];
          } else {
            let p = 10000;
            while (Object.values(r.uses).includes(p)) p++;
            r.uses[to] = p;
          }
        },
        unchangedIf: () => useNames(spec[sectionOf(from)][from].uses).includes(to),
      };
    }
    if (roll < 0.5 && users.length && targets.length > 1) {
      // addUse with a port: a new entry, or the same port again (no change).
      const from = pick(users);
      const r = spec[sectionOf(from)][from];
      const to = pick(targets.filter((t) => t !== from));
      if (!to) continue;
      const taken = usePorts(r.uses);
      const present = Object.hasOwn(taken, to);
      const port = present ? taken[to] : pick(PORTS.filter((p) => !Object.values(taken).includes(p)));
      return {
        desc: `addUse ${from} -> ${to} port ${port}`,
        run: (t) => addUse(t, from, to, port),
        mirror: () => {
          if (present) return;
          r.uses = usePorts(r.uses);
          r.uses[to] = port;
        },
        unchangedIf: () => present,
      };
    }
    if (roll < 0.56 && users.length) {
      const from = pick(users);
      const r = spec[sectionOf(from)][from];
      const taken = usePorts(r.uses);
      if (Object.keys(taken).length === 0) continue;
      const to = pick(Object.keys(taken));
      const free = PORTS.filter((p) => taken[to] === p || !Object.values(taken).includes(p));
      const port = pick(free);
      return {
        desc: `setUsePort ${from} -> ${to} port ${port}`,
        run: (t) => setUsePort(t, from, to, port),
        mirror: () => {
          r.uses = usePorts(r.uses);
          r.uses[to] = port;
        },
        unchangedIf: () => !Array.isArray(r.uses) && taken[to] === port,
      };
    }
    if (roll < 0.66 && users.length) {
      const from = pick(users);
      const current = useNames(spec[sectionOf(from)][from].uses);
      const to = current.length && rand() < 0.8 ? pick(current) : pick([...all, 'ghost']);
      return {
        desc: `removeUse ${from} -> ${to}`,
        run: (t) => removeUse(t, from, to),
        mirror: () => {
          dropUse(spec[sectionOf(from)][from], to);
        },
        unchangedIf: () => !current.includes(to),
      };
    }
    if (roll < 0.9 && all.length) {
      const name = pick(all);
      const sec = sectionOf(name);
      const [pathStr, type] = pick(sec === 'services' ? SERVICE_FIELDS : sec === 'jobs' ? JOB_FIELDS : DB_FIELDS);
      let value;
      if (!REQUIRED.has(pathStr) && rand() < 0.3) value = null;
      else if (type === 's') value = pick(TRICKY);
      else if (type === 'n') value = Math.floor(rand() * 9000);
      else if (type === 'f') value = pick([0.1, 0.5, 1, 2.75, 16]);
      else if (type === 'b') value = rand() < 0.5;
      else value = pick(['manual', 'beforeDeploy']);
      const segs = pathStr.split('.');
      return {
        desc: `setField ${name} ${pathStr} = ${JSON.stringify(value)}`,
        run: (t) => setField(t, name, pathStr, value),
        mirror: () => {
          const r = spec[sec][name];
          if (segs.length === 1) {
            if (value === null) delete r[segs[0]];
            else r[segs[0]] = value;
            return;
          }
          if (value === null) {
            if (!r[segs[0]] || !(segs[1] in r[segs[0]])) return;
            delete r[segs[0]][segs[1]];
            if (Object.keys(r[segs[0]]).length === 0) delete r[segs[0]];
          } else {
            (r[segs[0]] ??= {})[segs[1]] = value;
          }
        },
      };
    }
    if (all.length) {
      const name = pick(all);
      const to = fresh(pick(['r', 'no-more', 'x9']));
      return {
        desc: `renameResource ${name} -> ${to}`,
        run: (t) => renameResource(t, name, to),
        mirror: () => {
          const sec = sectionOf(name);
          spec[sec][to] = spec[sec][name];
          delete spec[sec][name];
          for (const u of [...users, to]) {
            const r = (spec.services || {})[u] || (spec.jobs || {})[u];
            renameUse(r, name, to);
          }
          if (spec.logs && spec.logs.loki === name) spec.logs.loki = to;
          if (spec.logs && spec.logs.victoriaLogs === name) spec.logs.victoriaLogs = to;
        },
      };
    }
  }
  throw new Error('no edit possible');
}

function expectedList(obj) {
  const out = [];
  for (const [sec, kind] of [['services', 'service'], ['jobs', 'job'], ['databases', 'database']]) {
    for (const [name, r] of Object.entries(obj.spec[sec] || {})) {
      out.push({ kind, name, uses: kind === 'database' ? [] : useNames(r.uses), ports: kind === 'database' ? {} : usePorts(r.uses) });
    }
  }
  return out.sort((a, b) => (a.name < b.name ? -1 : 1));
}

const SAMPLES = [
  ...REAL,
  { name: 'SHOP', text: SHOP },
  { name: 'SHOP crlf', text: crlf(SHOP) },
  { name: 'SHOP 4 spaces', text: wide(SHOP) },
  { name: 'SHOP no final newline', text: SHOP.slice(0, -1) },
  { name: 'COMMENTED', text: COMMENTED },
  { name: 'COMMENTED crlf 4 spaces', text: crlf(wide(COMMENTED)) },
  { name: 'demo-shop block uses', text: REAL.find((r) => r.name === 'demo-shop.yaml').text.replace(/^(\s+)uses: \[(\w+)\]$/gm, '$1uses:\n$1  - $2') },
  { name: 'demo-shop level block uses crlf', text: crlf(REAL.find((r) => r.name === 'demo-shop.yaml').text.replace(/^(\s+)uses: \[(\w+)\]$/gm, '$1uses:\n$1- "$2"  # dep')) },
  { name: 'MAPPED', text: MAPPED },
  { name: 'MAPPED crlf 4 spaces', text: crlf(wide(MAPPED)) },
  { name: 'bare', text: 'spec:\n  zone: z\n' },
  { name: 'bare 3 spaces', text: 'metadata:\n   name: x\nspec:\n   zone: z\n\n# bye\n' },
];

for (const [index, sample] of SAMPLES.entries()) {
  test(`random edits keep ${sample.name} valid and change only what was asked`, { skip: NO_RUBY }, () => {
    const original = sample.text;
    const usesCrlf = original.includes('\r\n');
    const endsWithNewline = original.endsWith('\n');
    const texts = [original];
    const expected = [];
    const descs = ['(original)'];
    for (const seed of [1, 2, 3]) {
      const rand = rng(index * 1000 + seed);
      const counter = { n: 1 };
      // The structure is only known once ruby has parsed the original, so the
      // first pass plans against listResources and the parse confirms below.
      let obj = sample.parsed ?? (sample.parsed = parse(original));
      obj = structuredClone(obj);
      let text = original;
      for (let step = 0; step < 40; step++) {
        const op = nextOp(obj, rand, counter);
        const unchanged = op.unchangedIf ? op.unchangedIf() : false;
        let next;
        try {
          next = op.run(text);
        } catch (err) {
          assert.fail(`${op.desc} threw: ${err.message}\n--- text ---\n${text}`);
        }
        if (unchanged) assert.equal(next, text, `${op.desc} should change nothing`);
        op.mirror();
        text = next;

        // Text-level invariants.
        assert.equal(text.endsWith('\n'), endsWithNewline, `${op.desc}: final newline`);
        if (usesCrlf) assert.equal(/(^|[^\r])\n/.test(text), false, `${op.desc}: bare LF in a CRLF file`);
        else assert.equal(text.includes('\r'), false, `${op.desc}: CR in an LF file`);
        assert.equal(/(\r?\n){3}$/.test(text) && !/(\r?\n){3}$/.test(original), false, `${op.desc}: blank lines at the end`);
        assert.equal(/[ \t]\r?\n/.test(text) && !/[ \t]\r?\n/.test(original), false, `${op.desc}: trailing whitespace`);

        // Our own reading agrees with the expected structure.
        const listed = listResources(text).sort((a, b) => (a.name < b.name ? -1 : 1));
        assert.deepEqual(listed, expectedList(obj), `${op.desc}: listResources\n${text}`);
        const lines = text.split(/\r?\n/);
        for (const r of listed) {
          const range = resourceRange(text, r.name);
          assert.ok(range && range.kind === r.kind && range.end > range.start, `${op.desc}: range of ${r.name}`);
          assert.match(lines[range.start], new RegExp(`^\\s+"?${r.name}"?:`), `${op.desc}: range start of ${r.name}`);
        }

        texts.push(text);
        expected.push(structuredClone(obj));
        descs.push(op.desc);
      }
    }
    // A real parser agrees: valid YAML, and exactly the expected structure —
    // which also proves nothing outside the edit changed in meaning.
    const parsed = parseAll(texts);
    for (let i = 1; i < parsed.length; i++) {
      assert.deepStrictEqual(parsed[i], expected[i - 1], `after ${descs[i]}:\n${texts[i]}`);
    }
  });
}

test('untouched lines stay byte for byte the same through a long edit sequence', () => {
  // Every line of the original that is not part of what was edited must
  // still be there, in order.
  let text = COMMENTED;
  text = addService(text, 'worker', { image: 'w:1', cpu: 0.5 });
  text = addUse(text, 'worker', 'main');
  text = addUse(text, 'worker', 'cache');
  text = setField(text, 'worker', 'resources.memory', '1Gi');
  text = renameResource(text, 'worker', 'bg');
  text = addJob(text, 'seed', { image: 's:1', run: 'manual' });
  text = removeUse(text, 'bg', 'main');
  text = setField(text, 'bg', 'resources', null);
  text = removeResource(text, 'seed');
  text = removeResource(text, 'bg');
  assert.equal(text, COMMENTED);
});

// ---------------------------------------------------------------------------
// Cases found by fuzzing mutated specs against a real parser
// ---------------------------------------------------------------------------

test('a value continued on a shallower line is not mistaken for structure', () => {
  // Parsers accept the continuation of `[ ]` at any indentation.
  const text = 'spec:\n  zone: z\n  secrets: [A,\nB]\n  services:\n    a:\n      image: x\n';
  assert.equal(addService(text, 'b', { image: 'w' }), text + '    b:\n      image: w\n');
  assert.equal(addJob(text, 'j', { image: 'w' }), text + '  jobs:\n    j:\n      image: w\n');
  const quoted = 'spec:\n  zone: z\n  services:\n    a:\n      image: x\n      host: "one\n  uses: [b]\n  two"\n    b:\n      image: w\n';
  assert.deepEqual(listNames(quoted).map((r) => r.name), ['a', 'b']);
  assert.equal(removeResource(quoted, 'b'), rep(quoted, '    b:\n      image: w\n', ''));
  throwsMsg(() => setField(quoted, 'a', 'host', 'h'), /services\.a\.host spans several lines/);
});

test('every edit refuses a quote or bracket that never closes', () => {
  const text = HEAD + '  secrets: [A,\n  services:\n    a:\n      image: x\n';
  throwsMsg(() => addService(text, 'b', { image: 'w' }), /line 7 opens a quote or bracket that is never closed; fix that in the text first/);
  throwsMsg(() => setField(text, 'a', 'image', 'w'), /line 7 opens a quote or bracket that is never closed/);
  // Reading still shows the map.
  assert.deepEqual(listNames(text), [{ kind: 'service', name: 'a', uses: [] }]);
  assert.deepEqual(resourceRange(text, 'a'), { kind: 'service', start: 8, end: 10 });
});

test('a block scalar at the end of a file without a final newline keeps its meaning', () => {
  const body = HEAD + '  services:\n    a:\n      image: x\n      command:\n        - |\n          echo a\n          echo b\n';
  // Removing what follows must not strip the line break that is part of the block.
  const text = body + '      uses: [b]\n    b:\n      image: w';
  assert.equal(removeUse(text, 'a', 'b'), body + '    b:\n      image: w');
  assert.equal(removeResource(text, 'b'), body);
  // Appending after a block that ends the file without a newline would add one to its text.
  const open = body.slice(0, -1);
  throwsMsg(() => addService(open, 'b', { image: 'w' }), /ends inside a multi-line block \(\| or >\) without a final newline; add a newline at the end/);
  throwsMsg(() => addUse(open + '\n    b:\n      image: w\n      command:\n        - |\n          x', 'b', 'a'), /ends inside a multi-line block/);
  assert.equal(setField(open, 'a', 'image', 'v'), rep(open, 'image: x', 'image: v'));
});

test('every edit refuses stray lines among the keys of spec or a section', () => {
  const stray = HEAD + '  services:\n    a:\n      image: x\n    oops\n';
  throwsMsg(() => addService(stray, 'b', { image: 'w' }), /spec\.services is not a plain mapping \(line 10\); edit the text instead/);
  const anchoredKey = HEAD + '  services:\n    &k a:\n      image: x\n';
  throwsMsg(() => addService(anchoredKey, 'b', { image: 'w' }), /spec\.services is not a plain mapping \(line 8\)/);
  const list = HEAD + '  - services\n';
  throwsMsg(() => addService(list, 'b', { image: 'w' }), /spec is not a plain mapping \(line 7\)/);
});

test('removeResource and renameResource refuse a reference they cannot be sure about', () => {
  const twice = HEAD + '  services:\n    a:\n      image: x\n      uses: [b]\n      uses: [c]\n    b:\n      image: w\n    c:\n      image: v\n    d:\n      image: u\n';
  throwsMsg(() => removeResource(twice, 'b'), /services\.a\.uses appears more than once/);
  throwsMsg(() => renameResource(twice, 'c', 'e'), /services\.a\.uses appears more than once/);
  assert.equal(removeResource(twice, 'd'), rep(twice, '    d:\n      image: u\n', ''));
  const tagged = HEAD + '  services:\n    a:\n      image: x\n      !!str uses: [b]\n    b:\n      image: w\n    d:\n      image: u\n';
  throwsMsg(() => removeResource(tagged, 'b'), /services\.a is not a plain mapping \(line 10\) and may refer to "b"/);
  assert.equal(removeResource(tagged, 'd'), rep(tagged, '    d:\n      image: u\n', ''));
});

// ---------------------------------------------------------------------------
// uses with ports (mapping forms)
// ---------------------------------------------------------------------------

test('usesOf gives effective ports for every form', () => {
  assert.deepEqual(usesOf(MAPPED, 'web'), [
    { name: 'api', port: 10000, explicit: true },
    { name: 'main', port: 5432, explicit: true },
  ]);
  assert.deepEqual(usesOf(MAPPED, 'api'), [
    { name: 'main', port: 5432, explicit: true },
    { name: 'cache', port: 6379, explicit: true },
  ]);
  assert.deepEqual(usesOf(COMMENTED, 'web'), [
    { name: 'api', port: 10000, explicit: false },
    { name: 'main', port: 10001, explicit: false },
  ]);
  assert.deepEqual(usesOf(COMMENTED, 'api'), [
    { name: 'main', port: 10000, explicit: false },
    { name: 'cache', port: 10001, explicit: false },
  ]);
  assert.deepEqual(usesOf(crlf(wide(MAPPED)), 'web'), usesOf(MAPPED, 'web'));
  const oneLine = HEAD + '  services:\n    a: {image: x, uses: {b: 81, "c": 82}}\n    b: {image: y, uses: [a, c]}\n    c: {image: z}\n';
  assert.deepEqual(usesOf(oneLine, 'a'), [{ name: 'b', port: 81, explicit: true }, { name: 'c', port: 82, explicit: true }]);
  assert.deepEqual(usesOf(oneLine, 'b'), [{ name: 'a', port: 10000, explicit: false }, { name: 'c', port: 10001, explicit: false }]);
});

test('usesOf never throws and returns [] when it cannot tell', () => {
  assert.deepEqual(usesOf(MAPPED, 'cache'), []);
  assert.deepEqual(usesOf(MAPPED, 'main'), []);
  assert.deepEqual(usesOf(MAPPED, 'nope'), []);
  assert.deepEqual(usesOf(rep(MAPPED, 'api: 10000   # http', 'api: *p'), 'web'), []);
  assert.deepEqual(usesOf(rep(MAPPED, 'api: 10000   # http', 'api:'), 'web'), []);
  assert.deepEqual(usesOf(rep(MAPPED, 'api: 10000   # http', 'api: 70000'), 'web'), []);
  assert.deepEqual(usesOf(rep(MAPPED, '{main: 5432, cache: 6379}', '{main: 5432,'), 'api'), []);
  for (const junk of ['', 'spec:', null, undefined, 5, {}, 'spec:\n\t- x', '{{{']) assert.deepEqual(usesOf(junk, 'a'), []);
});

test('listResources adds effective ports', () => {
  assert.deepEqual(listResources(MAPPED), [
    { kind: 'service', name: 'web', uses: ['api', 'main'], ports: { api: 10000, main: 5432 } },
    { kind: 'service', name: 'api', uses: ['main', 'cache'], ports: { main: 5432, cache: 6379 } },
    { kind: 'service', name: 'cache', uses: [], ports: {} },
    { kind: 'database', name: 'main', uses: [], ports: {} },
  ]);
  assert.deepEqual(listResources(SHOP), [
    { kind: 'service', name: 'web', uses: ['api'], ports: { api: 10000 } },
    { kind: 'service', name: 'api', uses: ['main'], ports: { main: 10000 } },
    { kind: 'job', name: 'migrate', uses: ['main'], ports: { main: 10000 } },
    { kind: 'database', name: 'main', uses: [], ports: {} },
  ]);
});

test('addUse without a port gives a mapping the next free port', () => {
  assert.equal(addUse(MAPPED, 'web', 'cache'), rep(MAPPED, '        "main": 5432\n', '        "main": 5432\n        cache: 10001\n'));
  assert.equal(addUse(MAPPED, 'api', 'web'), rep(MAPPED, '{main: 5432, cache: 6379}', '{main: 5432, cache: 6379, web: 10000}'));
  const gap = rep(MAPPED, '{main: 5432, cache: 6379}', '{ main: 10000, cache: 10002 }');
  assert.equal(addUse(gap, 'api', 'web'), rep(gap, '{ main: 10000, cache: 10002 }', '{ main: 10000, cache: 10002, web: 10001 }'));
  const empty = rep(MAPPED, '{main: 5432, cache: 6379}', '{}');
  assert.equal(addUse(empty, 'api', 'web'), rep(empty, 'uses: {}  # flow', 'uses: {web: 10000}  # flow'));
});

test('addUse with a port adds to a mapping in its own style', () => {
  assert.equal(addUse(MAPPED, 'web', 'cache', 6379), rep(MAPPED, '        "main": 5432\n', '        "main": 5432\n        cache: 6379\n'));
  assert.equal(addUse(MAPPED, 'api', 'web', 80), rep(MAPPED, '{main: 5432, cache: 6379}', '{main: 5432, cache: 6379, web: 80}'));
  const comma = rep(MAPPED, '{main: 5432, cache: 6379}', '{main: 5432, cache: 6379,}');
  assert.equal(addUse(comma, 'api', 'web', 80), rep(comma, '{main: 5432, cache: 6379,}', '{main: 5432, cache: 6379, web: 80,}'));
});

test('addUse with a port creates a block mapping when uses is absent', () => {
  assert.equal(addUse(MAPPED, 'cache', 'main', 5432), rep(MAPPED, '      image: c:1\n', '      image: c:1\n      uses:\n        main: 5432\n'));
  const text = crlf(wide(MAPPED));
  assert.equal(addUse(text, 'cache', 'main', 5432), rep(text, '            image: c:1\r\n', '            image: c:1\r\n            uses:\r\n                main: 5432\r\n'));
});

test('addUse with a port converts a flow list, keeping the comment', () => {
  assert.equal(
    addUse(COMMENTED, 'web', 'cache', 6379),
    rep(COMMENTED, '      uses: [ api, main ]   # in this order\n', '      uses:   # in this order\n        api: 10000\n        main: 10001\n        cache: 6379\n'),
  );
  assert.equal(addUse(SHOP, 'web', 'main', 5432), rep(SHOP, '      uses: [api]\n', '      uses:\n        api: 10000\n        main: 5432\n'));
  const text = crlf(wide(SHOP));
  assert.equal(addUse(text, 'web', 'main', 5432), rep(text, '            uses: [api]\r\n', '            uses:\r\n                api: 10000\r\n                main: 5432\r\n'));
  const quoted = rep(SHOP, 'uses: [api]', 'uses: ["api"]');
  assert.equal(addUse(quoted, 'web', 'main', 5432), rep(SHOP, '      uses: [api]\n', '      uses:\n        api: 10000\n        main: 5432\n'));
});

test('addUse with a port converts a block list, comments staying with their entries', () => {
  assert.equal(addUse(SHOP, 'api', 'web', 8080), rep(SHOP, '        - main\n', '        main: 10000\n        web: 8080\n'));
  // Items level with `uses:` have to move one step in to be keys of it.
  const text = rep(COMMENTED, '    cache:\n      image: redis:7\n', '    cache:\n      image: redis:7\n    extra:\n      image: e:1\n');
  assert.equal(
    addUse(text, 'api', 'extra', 9000),
    rep(text, '      - main   # the only database\n      - cache\n', '        main: 10000   # the only database\n        cache: 10001\n        extra: 9000\n'),
  );
  const four = wide(SHOP);
  assert.equal(addUse(four, 'api', 'web', 8080), rep(four, '                - main\n', '                main: 10000\n                web: 8080\n'));
});

test('addUse with a port fills an empty uses as a block mapping', () => {
  for (const [before, after] of [
    ['uses: []', 'uses:'],
    ['uses: []  # none', 'uses:  # none'],
    ['uses:', 'uses:'],
    ['uses: ~ # x', 'uses: # x'],
  ]) {
    const text = HEAD + `  services:\n    a:\n      image: x\n      ${before}\n    b:\n      image: w\n`;
    assert.equal(addUse(text, 'a', 'b', 81), rep(text, before + '\n', after + '\n        b: 81\n'), before);
  }
});

test('addUse with ports is idempotent and points at setUsePort for changes', () => {
  assert.equal(addUse(MAPPED, 'web', 'api'), MAPPED);
  assert.equal(addUse(MAPPED, 'web', 'api', 10000), MAPPED);
  assert.equal(addUse(MAPPED, 'web', 'main', 5432), MAPPED);
  assert.equal(addUse(MAPPED, 'api', 'cache', 6379), MAPPED);
  assert.equal(addUse(SHOP, 'web', 'api', 10000), SHOP); // the automatic port it already has
  const once = addUse(SHOP, 'web', 'main', 5432);
  assert.equal(addUse(once, 'web', 'main', 5432), once);
  throwsMsg(() => addUse(MAPPED, 'web', 'api', 81), /services\.web\.uses already has "api" on port 10000; use setUsePort to change it/);
  throwsMsg(() => addUse(SHOP, 'web', 'api', 81), /services\.web\.uses already has "api" on port 10000; use setUsePort/);
});

test('addUse refuses ports that are taken or out of range', () => {
  throwsMsg(() => addUse(MAPPED, 'web', 'cache', 5432), /services\.web\.uses already has port 5432, for "main"; choose another port/);
  throwsMsg(() => addUse(MAPPED, 'api', 'web', 6379), /services\.api\.uses already has port 6379, for "cache"/);
  // A list entry holds its automatic port.
  throwsMsg(() => addUse(SHOP, 'web', 'main', 10000), /services\.web\.uses already has port 10000, for "api"/);
  for (const bad of [0, -1, 65536, 1.5, '80', NaN, true]) {
    throwsMsg(() => addUse(MAPPED, 'web', 'cache', bad), /the port must be a whole number from 1 to 65535/);
  }
  assert.equal(addUse(MAPPED, 'web', 'cache', 65535), rep(MAPPED, '        "main": 5432\n', '        "main": 5432\n        cache: 65535\n'));
  assert.equal(addUse(MAPPED, 'web', 'cache', 1), rep(MAPPED, '        "main": 5432\n', '        "main": 5432\n        cache: 1\n'));
  assert.equal(addUse(MAPPED, 'web', 'cache', null), addUse(MAPPED, 'web', 'cache'));
});

test('setUsePort changes one port and keeps comments', () => {
  assert.equal(setUsePort(MAPPED, 'web', 'api', 8080), rep(MAPPED, 'api: 10000   # http', 'api: 8080   # http'));
  assert.equal(setUsePort(MAPPED, 'web', 'main', 15432), rep(MAPPED, '"main": 5432', '"main": 15432'));
  assert.equal(setUsePort(MAPPED, 'api', 'main', 15432), rep(MAPPED, '{main: 5432, cache: 6379}', '{main: 15432, cache: 6379}'));
  assert.equal(setUsePort(MAPPED, 'api', 'cache', 1), rep(MAPPED, '{main: 5432, cache: 6379}', '{main: 5432, cache: 1}'));
  const text = crlf(wide(MAPPED));
  assert.equal(setUsePort(text, 'web', 'api', 8080), rep(text, 'api: 10000   # http', 'api: 8080   # http'));
});

test('setUsePort converts a list to a block mapping first', () => {
  assert.equal(
    setUsePort(COMMENTED, 'web', 'main', 5432),
    rep(COMMENTED, '      uses: [ api, main ]   # in this order\n', '      uses:   # in this order\n        api: 10000\n        main: 5432\n'),
  );
  assert.equal(
    setUsePort(COMMENTED, 'api', 'cache', 6379),
    rep(COMMENTED, '      - main   # the only database\n      - cache\n', '        main: 10000   # the only database\n        cache: 6379\n'),
  );
  assert.equal(setUsePort(SHOP, 'api', 'main', 5432), rep(SHOP, '        - main\n', '        main: 5432\n'));
  const text = crlf(wide(SHOP));
  assert.equal(setUsePort(text, 'migrate', 'main', 5432), rep(text, '            uses: [main]\r\n', '            uses:\r\n                main: 5432\r\n'));
  // Asking for the automatic port pins it.
  assert.equal(setUsePort(SHOP, 'web', 'api', 10000), rep(SHOP, '      uses: [api]\n', '      uses:\n        api: 10000\n'));
});

test('setUsePort is idempotent on a mapping', () => {
  assert.equal(setUsePort(MAPPED, 'web', 'api', 10000), MAPPED);
  assert.equal(setUsePort(MAPPED, 'api', 'cache', 6379), MAPPED);
  const once = setUsePort(SHOP, 'api', 'main', 5432);
  assert.equal(setUsePort(once, 'api', 'main', 5432), once);
});

test('setUsePort refuses missing entries, taken ports and bad ports', () => {
  throwsMsg(() => setUsePort(MAPPED, 'web', 'cache', 81), /services\.web\.uses does not have "cache"; add it first/);
  throwsMsg(() => setUsePort(MAPPED, 'cache', 'main', 81), /services\.cache\.uses does not have "main"/);
  throwsMsg(() => setUsePort(MAPPED, 'web', 'api', 5432), /services\.web\.uses already has port 5432, for "main"/);
  throwsMsg(() => setUsePort(COMMENTED, 'web', 'main', 10000), /services\.web\.uses already has port 10000, for "api"/);
  throwsMsg(() => setUsePort(MAPPED, 'web', 'api', null), /a port is required; an entry of a mapping cannot go back to an automatic port/);
  throwsMsg(() => setUsePort(MAPPED, 'web', 'api', undefined), /a port is required/);
  throwsMsg(() => setUsePort(MAPPED, 'web', 'api', 0), /the port must be a whole number from 1 to 65535/);
  throwsMsg(() => setUsePort(MAPPED, 'web', 'api', '80'), /the port must be a whole number/);
  throwsMsg(() => setUsePort(MAPPED, 'main', 'api', 80), /databases\.main is a database/);
  throwsMsg(() => setUsePort(MAPPED, 'nope', 'api', 80), /no service, job or database named "nope"/);
});

test('removeUse removes a key of a mapping, and the mapping with its last key', () => {
  assert.equal(removeUse(MAPPED, 'web', 'api'), rep(MAPPED, '        api: 10000   # http\n', ''));
  assert.equal(removeUse(MAPPED, 'web', 'main'), rep(MAPPED, '        "main": 5432\n', ''));
  assert.equal(removeUse(removeUse(MAPPED, 'web', 'main'), 'web', 'api'), rep(MAPPED, '      uses:   # deps\n        api: 10000   # http\n        "main": 5432\n', ''));
  assert.equal(removeUse(MAPPED, 'api', 'main'), rep(MAPPED, '{main: 5432, cache: 6379}', '{cache: 6379}'));
  assert.equal(removeUse(MAPPED, 'api', 'cache'), rep(MAPPED, '{main: 5432, cache: 6379}', '{main: 5432}'));
  assert.equal(removeUse(removeUse(MAPPED, 'api', 'cache'), 'api', 'main'), rep(MAPPED, '      uses: {main: 5432, cache: 6379}  # flow\n', ''));
  const three = rep(MAPPED, '{main: 5432, cache: 6379}', '{ main: 5432, web: 80, cache: 6379 }');
  assert.equal(removeUse(three, 'api', 'web'), rep(three, '{ main: 5432, web: 80, cache: 6379 }', '{ main: 5432, cache: 6379 }'));
  assert.equal(removeUse(MAPPED, 'web', 'cache'), MAPPED);
  assert.equal(removeUse(addUse(MAPPED, 'web', 'cache', 6379), 'web', 'cache'), MAPPED);
  assert.equal(removeUse(addUse(MAPPED, 'api', 'web', 80), 'api', 'web'), MAPPED);
});

test('removeResource and renameResource follow references in mappings', () => {
  let gone = rep(MAPPED, '  databases:\n    main:\n      engine: postgres\n      storage: 1Gi\n', '');
  gone = rep(gone, '        "main": 5432\n', '');
  gone = rep(gone, '{main: 5432, cache: 6379}', '{cache: 6379}');
  assert.equal(removeResource(MAPPED, 'main'), gone);
  let renamed = rep(MAPPED, '    main:\n', '    pg:\n');
  renamed = rep(renamed, '"main": 5432', 'pg: 5432');
  renamed = rep(renamed, '{main: 5432, cache: 6379}', '{pg: 5432, cache: 6379}');
  assert.equal(renameResource(MAPPED, 'main', 'pg'), renamed);
  let api = rep(MAPPED, '    api:\n', '    backend:\n');
  api = rep(api, 'api: 10000   # http', 'backend: 10000   # http');
  assert.equal(renameResource(MAPPED, 'api', 'backend'), api);
  const text = crlf(wide(MAPPED));
  assert.equal(renameResource(renameResource(text, 'main', 'pg'), 'pg', 'main'), rep(text, '"main": 5432', 'main: 5432'));
});

test('edits refuse a uses mapping whose values are not plain ports', () => {
  const block = (line) => rep(MAPPED, 'api: 10000   # http', line);
  const flow = (v) => rep(MAPPED, '{main: 5432, cache: 6379}', v);
  const port = /services\.web\.uses has a port that is not a plain whole number from 1 to 65535; edit the text instead/;
  for (const line of ['api:', 'api: "10000"', 'api: !!int 10000', 'api: [10000]', 'api: 0', 'api: 65536', 'api: 010000', 'api: 1.5', 'api: auto']) {
    throwsMsg(() => addUse(block(line), 'web', 'cache'), port);
    throwsMsg(() => setUsePort(block(line), 'web', 'main', 81), port);
    throwsMsg(() => removeUse(block(line), 'web', 'main'), port);
  }
  throwsMsg(() => addUse(block('api: *p'), 'web', 'cache'), /services\.web\.uses uses a YAML anchor or alias/);
  throwsMsg(() => addUse(block('api: &p 10000'), 'web', 'cache'), /services\.web\.uses uses a YAML anchor or alias/);
  throwsMsg(() => addUse(block('<<: *ports'), 'web', 'cache'), /services\.web\.uses uses a YAML merge key/);
  throwsMsg(() => addUse(block('api:\n          port: 1'), 'web', 'cache'), port);
  throwsMsg(() => addUse(block('api: 10000\n          more: 1'), 'web', 'cache'), /services\.web\.uses is not a simple mapping of names to ports/);
  throwsMsg(() => addUse(block('api: 10000\n        - x'), 'web', 'cache'), /services\.web\.uses is not a simple mapping of names to ports/);
  throwsMsg(() => addUse(flow('{main: 5432,\n        cache: 6379}'), 'api', 'web'), /services\.api\.uses spans several lines in \{ \} form/);
  throwsMsg(() => addUse(flow('{main: {port: 1}}'), 'api', 'web'), /services\.api\.uses is not a simple mapping of names to ports/);
  throwsMsg(() => addUse(flow('{main}'), 'api', 'web'), /services\.api\.uses is not a simple mapping of names to ports/);
  throwsMsg(() => addUse(flow('{main:5432}'), 'api', 'web'), /services\.api\.uses is not a simple mapping of names to ports/);
  throwsMsg(() => addUse(flow('{main: *p}'), 'api', 'web'), /services\.api\.uses uses a YAML anchor or alias/);
  throwsMsg(() => addUse(flow('{main: "5432"}'), 'api', 'web'), /services\.api\.uses has a port that is not a plain whole number/);
  // What does not mention the name is not in the way of removing or renaming something else.
  assert.equal(renameResource(block('api: *p'), 'cache', 'redis'), rep(rep(block('api: *p'), '    cache:\n', '    redis:\n'), 'cache: 6379', 'redis: 6379'));
  throwsMsg(() => renameResource(block('api: *p'), 'api', 'backend'), /services\.web\.uses uses a YAML anchor or alias/);
  // A list that names something twice cannot become a mapping.
  const twice = rep(SHOP, 'uses: [api]', 'uses: [api, api]');
  throwsMsg(() => addUse(twice, 'web', 'main', 81), /services\.web\.uses lists a name twice/);
});

test('a real parser reads the mapping forms as name -> integer', { skip: NO_RUBY }, () => {
  const texts = [
    addUse(MAPPED, 'web', 'cache'),
    addUse(MAPPED, 'api', 'web', 80),
    addUse(COMMENTED, 'web', 'cache', 6379),
    setUsePort(COMMENTED, 'api', 'cache', 6379),
    addUse(crlf(wide(SHOP)), 'migrate', 'api', 9000),
    addUse(MAPPED, 'cache', 'main', 5432),
    removeUse(MAPPED, 'api', 'main'),
    renameResource(MAPPED, 'main', 'on'),
  ];
  const docs = parseAll(texts);
  assert.deepStrictEqual(docs[0].spec.services.web.uses, { api: 10000, main: 5432, cache: 10001 });
  assert.deepStrictEqual(docs[1].spec.services.api.uses, { main: 5432, cache: 6379, web: 80 });
  assert.deepStrictEqual(docs[2].spec.services.web.uses, { api: 10000, main: 10001, cache: 6379 });
  assert.deepStrictEqual(docs[3].spec.services.api.uses, { main: 10000, cache: 6379 });
  assert.deepStrictEqual(docs[4].spec.jobs.migrate.uses, { main: 10000, api: 9000 });
  assert.deepStrictEqual(docs[5].spec.services.cache.uses, { main: 5432 });
  assert.deepStrictEqual(docs[6].spec.services.api.uses, { cache: 6379 });
  assert.deepStrictEqual(docs[7].spec.services.web.uses, { api: 10000, on: 5432 });
  assert.deepStrictEqual(docs[7].spec.services.api.uses, { on: 5432, cache: 6379 });
  // usesOf agrees with the parser on every one of them.
  texts.forEach((text, i) => {
    for (const [name, svc] of Object.entries({ ...docs[i].spec.services, ...(docs[i].spec.jobs || {}) })) {
      const u = svc.uses || {};
      const want = Array.isArray(u) ? u.map((n, k) => [n, 10000 + k]) : Object.entries(u);
      assert.deepEqual(usesOf(text, name).map((x) => [x.name, x.port]), want, `${i} ${name}`);
    }
  });
});

test('addDatabase takes an engine, and only one it knows', () => {
  const text = 'apiVersion: fyrtal/v1alpha1\nkind: Application\nmetadata:\n  name: p\nspec:\n  zone: z\n';
  const out = addDatabase(text, 'cache', { storage: '1Gi', engine: 'redis' });
  assert.match(out, /databases:\n    cache:\n      engine: redis\n      storage: "?1Gi"?\n/);
  const sq = addDatabase(text, 'notes', { storage: '200Mi', engine: 'sqlite' });
  assert.match(sq, /databases:\n    notes:\n      engine: sqlite\n      storage: "?200Mi"?\n/);
  assert.throws(() => addDatabase(text, 'x', { storage: '1Gi', engine: 'mysql' }), /engine must be/);
});

test('addJob writes a schedule quoted, and only with run schedule', () => {
  const text = 'apiVersion: fyrtal/v1alpha1\nkind: Application\nmetadata:\n  name: p\nspec:\n  zone: z\n';
  const out = addJob(text, 'nightly', { image: 'busybox', run: 'schedule', schedule: '0 3 * * *' });
  assert.match(out, /run: schedule\n      schedule: "0 3 \* \* \*"\n/);
  assert.throws(() => addJob(text, 'a', { image: 'busybox', run: 'schedule' }), /schedule goes with/);
  assert.throws(() => addJob(text, 'a', { image: 'busybox', run: 'manual', schedule: '0 3 * * *' }), /schedule goes with/);
});

test('addBucket, setDatabaseBackup, and bucket uses round-trip cleanly', { skip: NO_RUBY }, () => {
  let text = addBucket(SHOP, 'backups', {
    endpoint: 'https://acct.r2.cloudflarestorage.com',
    bucket: 'shop-backups',
    region: 'auto',
    accessKeySecret: 'R2_KEY',
    secretKeySecret: 'R2_SECRET',
    forcePathStyle: true,
  });
  text = setDatabaseBackup(text, 'main', {
    bucket: 'backups',
    schedule: '0 2 * * *',
    retentionDays: 30,
    pointInTime: true,
  });
  text = addUse(text, 'api', 'backups');
  const doc = parse(text);
  assert.deepEqual(doc.spec.secrets, ['SESSION_KEY', 'R2_KEY', 'R2_SECRET']);
  assert.equal(doc.spec.buckets.backups.bucket, 'shop-backups');
  assert.equal(doc.spec.buckets.backups.forcePathStyle, true);
  assert.equal(doc.spec.databases.main.backup.bucket, 'backups');
  assert.equal(doc.spec.databases.main.backup.pointInTime, true);
  assert.deepEqual(doc.spec.services.api.uses, ['main', 'backups']);
  // Bucket takes no local port; main keeps 10000.
  assert.deepEqual(usesOf(text, 'api'), [
    { name: 'main', port: 10000, explicit: false },
    { name: 'backups', port: null, explicit: false },
  ]);
  throwsMsg(() => addUse(text, 'web', 'backups', 9000), /buckets are reached over HTTPS and do not take a local port/);
  throwsMsg(() => setUsePort(text, 'api', 'backups', 9000), /does not take a local port/);

  // Renaming a bucket updates both uses and databases.<db>.backup.bucket.
  const renamed = renameResource(text, 'backups', 'archive');
  const rDoc = parse(renamed);
  assert.equal(rDoc.spec.databases.main.backup.bucket, 'archive');
  assert.deepEqual(rDoc.spec.services.api.uses, ['main', 'archive']);

  // Removing a bucket drops it from uses and removes databases.<db>.backup.
  const removed = removeResource(renamed, 'archive');
  const rmDoc = parse(removed);
  assert.equal(rmDoc.spec.buckets, undefined);
  assert.equal(rmDoc.spec.databases.main.backup, undefined);
  assert.deepEqual(rmDoc.spec.services.api.uses, ['main']);
});

test('setRoute adds, updates, renames, and removes path routes cleanly', { skip: NO_RUBY }, () => {
  let text = setRoute(SHOP, 'app.example.com', '/', 'web');
  text = setRoute(text, 'app.example.com', '/api', 'api');
  let doc = parse(text);
  assert.deepEqual(doc.spec.routes['app.example.com'], { '/': 'web', '/api': 'api' });

  // Renaming a routed service updates spec.routes.
  const renamed = renameResource(text, 'api', 'backend');
  assert.deepEqual(parse(renamed).spec.routes['app.example.com'], { '/': 'web', '/api': 'backend' });

  // Removing a route cleans up empty host and routes mappings.
  let cleaned = setRoute(text, 'app.example.com', '/api', null);
  assert.deepEqual(parse(cleaned).spec.routes['app.example.com'], { '/': 'web' });
  cleaned = setRoute(cleaned, 'app.example.com', '/', null);
  assert.equal(parse(cleaned).spec.routes, undefined);

  // Removing a service cleans up routes targeting it.
  const droppedApi = removeResource(text, 'api');
  assert.deepEqual(parse(droppedApi).spec.routes['app.example.com'], { '/': 'web' });
});

test('diffLines reports unified hunks and detects identical texts', () => {
  assert.deepEqual(diffLines(SHOP, SHOP), { changed: false, hunks: [] });
  const next = setField(SHOP, 'web', 'replicas', 4);
  const diff = diffLines(SHOP, next, 1);
  assert.equal(diff.changed, true);
  assert.equal(diff.hunks.length, 1);
  const kinds = diff.hunks[0].lines.map((l) => `${l.kind}:${l.text.trim()}`);
  assert.ok(kinds.includes('del:replicas: 2'));
  assert.ok(kinds.includes('add:replicas: 4'));
});

test('setDatabaseBackup configures SQLite backups without pointInTime', { skip: NO_RUBY }, () => {
  let text = addDatabase(SHOP, 'edge-db', { engine: 'sqlite', storage: '2Gi' });
  text = addBucket(text, 'backups', {
    endpoint: 'https://s3.eu-central-1.amazonaws.com',
    bucket: 'sqlite-backups',
    region: 'auto',
    accessKeySecret: 'S3_ACCESS_KEY_ID',
    secretKeySecret: 'S3_SECRET_ACCESS_KEY',
  });
  text = setDatabaseBackup(text, 'edge-db', {
    bucket: 'backups',
    schedule: '0 2 * * *',
    retentionDays: 14,
    pointInTime: false,
  });
  const doc = parse(text);
  assert.equal(doc.spec.databases['edge-db'].engine, 'sqlite');
  assert.equal(doc.spec.databases['edge-db'].backup.bucket, 'backups');
  assert.equal(doc.spec.databases['edge-db'].backup.retentionDays, 14);
  assert.equal(doc.spec.databases['edge-db'].backup.pointInTime, undefined);
});

test('spec.functions supports resourceRange, uses, routes, rename, and remove', { skip: NO_RUBY }, () => {
  const base =
    'apiVersion: fyrtal/v1alpha1\n' +
    'kind: Application\n' +
    'metadata:\n' +
    '  name: hooks\n' +
    'spec:\n' +
    '  zone: fsn1\n' +
    '  services:\n' +
    '    api:\n' +
    '      image: ghcr.io/acme/api:1\n' +
    '      port: 8080\n' +
    '  functions:\n' +
    '    webhook:\n' +
    '      image: ghcr.io/acme/webhook:1\n' +
    '      public: true\n';
  assert.ok(resourceRange(base, 'webhook'));
  assert.ok(listResources(base).some((r) => r.kind === 'function' && r.name === 'webhook'));

  let text = addUse(base, 'webhook', 'api');
  text = setRoute(text, 'hooks.example.com', '/in', 'webhook');
  let doc = parse(text);
  assert.deepEqual(doc.spec.functions.webhook.uses, ['api']);
  assert.equal(doc.spec.routes['hooks.example.com']['/in'], 'webhook');

  const renamed = renameResource(text, 'webhook', 'ingest');
  doc = parse(renamed);
  assert.equal(doc.spec.functions.webhook, undefined);
  assert.deepEqual(doc.spec.functions.ingest.uses, ['api']);
  assert.equal(doc.spec.routes['hooks.example.com']['/in'], 'ingest');

  const unlinked = removeUse(renamed, 'ingest', 'api');
  assert.equal(parse(unlinked).spec.functions.ingest.uses, undefined);

  const removed = removeResource(renamed, 'ingest');
  doc = parse(removed);
  assert.equal(doc.spec.functions, undefined);
  assert.equal(doc.spec.routes, undefined);
});

