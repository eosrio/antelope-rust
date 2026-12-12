import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

// This example covers only the three strong votes from the fixed test committee.
// All four weights are one. Chain history, header validity and policy changes
// are outside the scope of this signature check.
const get = id => document.getElementById('pq-' + id);
const section = document.getElementById('post-quantum');
const lab = get('lab');
const reset = get('reset');
const bits = get('bits');
const sample = __TEST_COMMITTEE__;
const decode = data => Uint8Array.from(atob(data.join('')), c => c.charCodeAt(0));
const digest = decode(sample.digest);
const votes = sample.votes.map(([key, sig]) => ({ key: decode(key), sig: decode(sig) }));
const original = votes[0].sig[0];
const bitMask = index => 128 >> index;
const check = ({ key, sig }) => ml_dsa87.verify(sig, digest, key);

let fixedVotes;
function render() {
  // Only the first byte of the first signature can change. The other
  // two signatures have already been checked against their public keys.
  const current = votes[0].sig[0];
  const accepted = check(votes[0]);
  const count = fixedVotes + Number(accepted);
  const met = count >= sample.threshold;
  for (let i = 0; i < 8; i++) {
    const button = bits.children[i];
    const mask = bitMask(i);
    button.textContent = current & mask ? '1' : '0';
    button.setAttribute('aria-label', 'Bit ' + (i + 1) + ', value ' + button.textContent);
    button.setAttribute('aria-pressed', String(Boolean((current ^ original) & mask)));
  }
  section.dataset.quorum = met ? 'met' : 'lost';
  get('n').textContent = String(count);
  get('state').textContent = met ? 'Quorum met' : 'No quorum';
  get('response').textContent = met
    ? '3 valid signatures. The votes reach quorum.'
    : 'Signature 1 failed. Only 2 votes count. Quorum lost.';
  reset.disabled = current === original;
}

function unavailable() {
  lab.hidden = true;
  get('static').hidden = false;
  get('static').textContent = 'Signature verification is unavailable in this browser.';
  get('n').textContent = '–';
  get('state').textContent = 'Unchecked';
  delete section.dataset.quorum;
}

function update(value) {
  votes[0].sig[0] = value;
  try {
    render();
    return true;
  } catch {
    unavailable();
    return false;
  }
}

function start() {
  fixedVotes = votes.slice(1).filter(check).length;
  if (votes.length !== 3 || sample.threshold !== 3 || fixedVotes !== 2) {
    unavailable();
    return;
  }
  for (let i = 0; i < 8; i++) {
    const button = document.createElement('button');
    button.type = 'button';
    button.addEventListener('click', () => update(votes[0].sig[0] ^ bitMask(i)));
    bits.append(button);
  }
  reset.addEventListener('click', () => {
    if (update(original)) bits.firstElementChild.focus({preventScroll:true});
  });
  if (update(original)) {
    get('static').hidden = true;
    lab.hidden = false;
  }
}

try {
  start();
} catch {
  unavailable();
}
