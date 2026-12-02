/** Recompute the paper summaries from the archived observations.
 * Usage: node rebuild-paper.mjs OUTPUT_DIRECTORY
 * Uses only Node's standard library. No protocol or benchmark process is started.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';

const here = dirname(fileURLToPath(import.meta.url));
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const decode = path => path.endsWith('.gz') ? gunzipSync(readFileSync(path)) : readFileSync(path);
const json = path => JSON.parse(decode(path));
const serialize = value => Buffer.from(JSON.stringify(value, null, 2) + '\n');
const manifest = json(join(here, 'archive-manifest.json'));
function input(name) {
  const item = manifest.files.find(record => record.path === name || record.path === name + '.gz');
  assert(item, name);
  return join(here, item.path);
}

if (!process.argv[2]) throw Error('Supply the destination directory for the recalculated summaries.');
for (const item of manifest.files) {
  const path = join(here, item.path);
  assert.equal(hash(readFileSync(path)), item.sha256, item.path + ' stored bytes');
  if (item.content_sha256) assert.equal(hash(decode(path)), item.content_sha256, item.path + ' decoded bytes');
}
const scratch = mkdtempSync(join(tmpdir(), 'da2one-summary-'));
function materialize(name, data) {
  const path = join(scratch, name);
  mkdirSync(dirname(path), { recursive: true });
  assert.equal(hash(data), manifest.aggregate_inputs[name].public_sha256, name);
  writeFileSync(path, data);
}
try {
  for (const name of Object.keys(manifest.aggregate_inputs)) {
    if (name === 'eager/control-merged.json' || name === 'pressure/pressure-merged.json') continue;
    materialize(name, decode(input(name)));
  }
  const eager = json(input('eager/control-index.json'));
  const blocks = new Map(eager.provenance.raw_shards.map(shard => [
    shard.file, json(input('eager/' + shard.file)),
  ]));
  for (const c of eager.cases) for (const [scheme, cell] of Object.entries(c.schemes)) {
    cell.samples = cell.sample_sources.map(s => {
      const part = blocks.get(s.file);
      assert.equal(part.cases[0].registered, c.registered);
      return part.cases[0].schemes[scheme].samples[s.row];
    });
  }
  materialize('eager/control-merged.json', serialize(eager));
  const pressure = json(input('pressure/pressure-index.json'));
  const historicPath = join(here, manifest.historical_session.source);
  assert.equal(hash(readFileSync(historicPath)), manifest.historical_session.stored_sha256,
    'Historical session (27 trials) does not match the distributed report');
  const sessions = [json(historicPath), json(input('pressure/pressure-new.json'))];
  pressure.trials = sessions.flatMap((s, i) => {
    assert.equal(s.trials.length, i === 0 ? 27 : 18);
    return s.trials.map(t => ({ ...t, session: i + 1, session_run: t.run, run: t.run + (i === 0 ? 0 : 3) }));
  });
  materialize('pressure/pressure-merged.json', serialize(pressure));
  const output = resolve(process.argv[2]);
  const run = spawnSync(process.execPath, [join(here, 'aggregate-paper.mjs'), scratch, output], { stdio: 'inherit' });
  if (run.error) throw run.error;
  assert.equal(run.status, 0, 'Summary calculation failed.');
  for (const [name, expected] of Object.entries(manifest.expected_outputs)) {
    assert.equal(hash(readFileSync(join(output, name))), expected, name + ' differs from paper');
  }
  console.log('Verified archived inputs and all four outputs against the paper.');
} finally {
  assert.equal(dirname(scratch), resolve(tmpdir()));
  assert(basename(scratch).startsWith('da2one-summary-'));
  rmSync(scratch, { recursive: true, force: true });
}
