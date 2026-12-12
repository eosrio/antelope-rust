import { build } from 'esbuild';
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { strict as assert } from 'node:assert';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

const read = path => readFileSync(path, 'utf8');
const packages = {'@noble/post-quantum':'0.8.0', '@noble/hashes':'2.5.0', '@noble/curves':'2.5.0', esbuild:'0.28.2'};
for (const [pkg, version] of Object.entries(packages)) {
  assert.equal(JSON.parse(read('node_modules/' + pkg + '/package.json')).version, version);
}
const source = read('../light-client-demo/fixtures/pq_and_action_proofs.json');
assert.equal(createHash('sha256').update(source).digest('hex'),
  'e28888995d33c2b988f94119814ac60394753ece7b0a6f175b725391394f8121');
const { qc, active_policy: policy, target_strong_digest } = JSON.parse(source).mldsa87.standalone_request;
const digest = Buffer.from(target_strong_digest, 'hex');
const chunks = bytes => Buffer.from(bytes).toString('base64').match(/.{1,1024}/g);
assert.equal(qc.block_num, 10);
// The two script-free examples show byte 11010110 with the high bit toggled.
assert.equal(qc.signatures[0].signature.MlDsa87[0], 0b11010110);
assert.equal(policy.threshold, 3);
assert.deepEqual(policy.finalizers.map(f => f.weight), [1, 1, 1, 1]);
assert.deepEqual(qc.active_policy_sig.strong_votes, {num_bits: 4, bytes: [7]});
assert.deepEqual(qc.active_policy_sig.signature_indices, [0, 1, 2]);
assert.equal(qc.signatures.length, 3);
const votes = qc.signatures.map((vote, i) => {
  const pk = Uint8Array.from(policy.finalizers[i].public_key.MlDsa87);
  const sig = Uint8Array.from(vote.signature.MlDsa87);
  assert(ml_dsa87.verify(sig, digest, pk));
  for (let bit = 0; bit < 8; bit++) {
    const modified = sig.slice();
    modified[0] ^= 1 << bit;
    assert(!ml_dsa87.verify(modified, digest, pk));
  }
  return [chunks(pk), chunks(sig)];
});

const {outputFiles, metafile} = await build({
  entryPoints:['pq-lab.mjs'], platform:'browser', target:'es2020', format:'iife',
  define:{__TEST_COMMITTEE__:JSON.stringify({threshold:policy.threshold,digest:chunks(digest),votes})},
  bundle:true, metafile:true, write:false, minify:true, lineLimit:1024, legalComments:'inline'
});
const modules = Object.keys(packages).filter(name =>
  Object.keys(metafile.inputs).some(path => path.includes('node_modules/' + name + '/')));
assert(modules.includes('@noble/post-quantum') && modules.includes('@noble/hashes'));
const licenses = modules.map(name => name + ' ' + packages[name] + '\n' + read('node_modules/' + name + '/LICENSE')).join('\n');
writeFileSync('assets/pq.js', '/*!\n' + licenses + '*/\n' + outputFiles[0].text);
