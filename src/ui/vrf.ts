/**
 * Exhibit 4 — VRF LABEL PRIVACY. Real ECVRF-EDWARDS25519-SHA512-TAI
 * (RFC 9381, KAT-tested against Appendix B.3) maps a username to its tree
 * label: unpredictable to observers, verifiable by the user who holds the
 * proof. Deep dive lives in the sibling vrf-gate lab.
 */

import { bytesToHex, utf8ToBytes } from '../core/bytes';
import { publicKey, vrfProve, vrfVerify } from '../vrf/ecvrf';
import { clear, el, liveRegion, resultChip, short, verdictChip } from './dom';
import { LABS } from './links';
import { getState } from './state';

export function mountVrf(container: HTMLElement): void {
  const state = getState();
  const vrfPk = publicKey(state.vrfSk);

  const out = liveRegion();
  const observer = el('div', {});
  const nameInput = el('input', { type: 'text', id: 'vrf-name', value: 'bob' }) as HTMLInputElement;
  const deriveBtn = el('button', { className: 'btn btn-primary', id: 'vrf-derive', type: 'button' }, 'Derive private label') as HTMLButtonElement;
  const tamperBtn = el('button', { className: 'btn btn-danger', id: 'vrf-tamper', type: 'button', disabled: true }, 'Flip a byte in the proof') as HTMLButtonElement;

  let lastPi: Uint8Array | null = null;
  let lastName = '';

  function treeIndex(beta: Uint8Array): number {
    // Teaching projection: first 3 bytes of beta → an index into 2^24 slots.
    return (beta[0] << 16) | (beta[1] << 8) | beta[2];
  }

  // A realistic-sized directory so the anonymity is visceral, not a toy of three.
  const DIRECTORY_USERS = [
    'alice', 'bob', 'carol', 'dave', 'erin', 'frank', 'grace', 'heidi',
    'ivan', 'judy', 'mallory', 'niaj', 'olivia', 'peggy', 'rupert',
    'sybil', 'trent', 'victor', 'walter', 'wendy', 'craig', 'chuck',
  ];

  function renderObserver(highlight: string | null): void {
    clear(observer);
    // Every account's real VRF label, sorted by label — i.e. tree order, which
    // is exactly what an observer walking the published tree would see.
    const labels = DIRECTORY_USERS
      .map((u) => ({ u, beta: vrfProve(state.vrfSk, utf8ToBytes(u)).beta }))
      .sort((a, b) => bytesToHex(a.beta).localeCompare(bytesToHex(b.beta)));
    const ul = el('ul', { className: 'label-list', role: 'list' });
    for (const { u, beta } of labels) {
      const mine = highlight === u;
      ul.append(
        el(
          'li',
          { className: mine ? 'label-mine' : '', role: 'listitem' },
          el('code', {}, `slot ${treeIndex(beta).toString().padStart(8, '0')} · label ${short(bytesToHex(beta), 24)}`),
          mine ? ' ← label proved by the directory for this username' : '',
        ),
      );
    }
    observer.append(
      el('h3', {}, `What an observer sees: ${labels.length} opaque labels`),
      el(
        'p',
        { className: 'note' },
        highlight && DIRECTORY_USERS.includes(highlight)
          ? `The directory generated the proof for the highlighted username. Anyone with its public VRF key, the username and that proof can verify the label.`
          : highlight
            ? 'The directory can prove the label for any username. This username has no row in the classroom catalog.'
            : 'Ask the directory to prove a username’s label. The table highlights a row only for an existing classroom account.',
      ),
      el('div', { className: 'label-scroll', tabindex: '0', role: 'region', 'aria-label': 'Published directory labels' }, ul),
      el(
        'p',
        { className: 'note' },
        'The rows are sorted by label. The public list shows slot numbers and label prefixes. A reader who also receives a username and its proof can check the mapping with the directory’s public VRF key.',
      ),
    );
  }

  function derive(): void {
    clear(out);
    const name = nameInput.value;
    if (name.length === 0) {
      lastName = '';
      lastPi = null;
      tamperBtn.disabled = true;
      nameInput.setAttribute('aria-invalid', 'true');
      out.append(el('p', { className: 'note', id: 'vrf-name-error' }, 'Enter a username before deriving a label.'));
      nameInput.setAttribute('aria-describedby', 'vrf-name-error');
      renderObserver(null);
      nameInput.focus();
      return;
    }
    nameInput.removeAttribute('aria-invalid');
    nameInput.removeAttribute('aria-describedby');
    lastName = name;
    const usernameBytes = utf8ToBytes(name);
    const proof = vrfProve(state.vrfSk, usernameBytes);
    lastPi = proof.pi;
    tamperBtn.disabled = false;

    const ver = vrfVerify(vrfPk, usernameBytes, proof.pi);
    out.append(
      el(
        'dl',
        { className: 'kv' },
        el('dt', {}, 'username (VRF input α)'),
        el('dd', {}, el('code', { className: 'vrf-entered-name' }, name)),
        el('dt', {}, 'tree slot'),
        el('dd', {}, el('code', {}, String(treeIndex(proof.beta)))),
        el('dt', {}, 'label β = VRF(sk, α) — 64 bytes'),
        el('dd', {}, el('code', {}, bytesToHex(proof.beta))),
        el('dt', {}, 'proof π — 80 bytes (Γ ‖ c ‖ s)'),
        el('dd', {}, el('code', {}, bytesToHex(proof.pi))),
        el('dt', {}, 'Directory VRF public key — 32 bytes'),
        el('dd', {}, el('code', { id: 'vrf-result-public-key' }, bytesToHex(vrfPk))),
        el('dt', {}, 'Exact UTF-8 username bytes (hex)'),
        el('dd', {}, el('code', { id: 'vrf-result-input-bytes' }, bytesToHex(usernameBytes))),
        el('dt', {}, 'try-and-increment counter'),
        el('dd', {}, `hashed to the curve on ctr = ${proof.intermediates.ctr}`),
      ),
      resultChip('Client verifies ECVRF_verify(pk, α, π)', ver.valid),
      el(
        'p',
        { className: 'note' },
        'Verification establishes the full 64-byte RFC output β for this username and public key. Its first 24 bits select the classroom slot, so distinct outputs can share a slot. The KEYTRANS draft’s Ed25519 suite uses a 32-byte output and an 80-byte proof. Checking that a record is in the tree takes a separate inclusion proof.',
      ),
    );
    renderObserver(name);
  }

  function tamper(): void {
    if (!lastPi) return;
    const flipped = lastPi.slice();
    flipped[40] ^= 0x01; // one bit, inside the challenge scalar c
    const ver = vrfVerify(vrfPk, utf8ToBytes(lastName), flipped);
    out.append(
      el(
        'div',
        { className: 'verdict-row' },
        el(
          'div',
          { className: 'verdict-slot' },
          el('p', { className: 'slot-title' }, 'You flipped bit 0 of byte 40 (inside c)'),
          resultChip('ECVRF_verify on the tampered proof', ver.valid),
          ver.valid
            ? verdictChip('alarm', 'UNEXPECTED ACCEPTANCE — the modified proof passed verification')
            : verdictChip('safe', 'REJECTED — the modified proof failed verification'),
          el(
            'p',
            { className: 'note' },
            ver.valid
              ? 'The expected rejection was not observed. The result needs investigation.'
              : 'Verification rejected this modified proof. VRF uniqueness concerns the full output for a fixed public key and username.',
          ),
        ),
      ),
    );
    if (document.activeElement === tamperBtn) deriveBtn.focus();
    tamperBtn.disabled = true;
  }

  deriveBtn.addEventListener('click', derive);
  tamperBtn.addEventListener('click', tamper);
  nameInput.addEventListener('input', () => {
    const hadError = nameInput.hasAttribute('aria-invalid');
    nameInput.removeAttribute('aria-invalid');
    nameInput.removeAttribute('aria-describedby');
    if (!hadError && (!lastPi || nameInput.value === lastName)) return;
    lastPi = null;
    lastName = '';
    tamperBtn.disabled = true;
    clear(out);
    out.append(el('p', { className: 'note' }, 'Username changed. Derive a label for the current name.'));
    renderObserver(null);
  });

  container.append(
    el(
      'section',
      { className: 'panel', 'aria-labelledby': 'vrf-h' },
      el('h2', { id: 'vrf-h', tabindex: '-1' }, '4 · Label privacy against offline enumeration'),
      el(
        'p',
        { className: 'panel-lede' },
        'A public list of usernames exposes membership. KEYTRANS-style systems use a verifiable random function to limit offline guessing against published labels. The directory still sees the username for each query, and query access controls what requesting clients can learn. This exhibit shows the full RFC 9381 output and a 24-bit classroom slot. The proof uses the entered text, including spaces. An empty field produces no proof.',
      ),
      el(
        'p',
        { className: 'note' },
        'In the KEYTRANS architecture, an authorized lookup may reveal how many versions a label has had and roughly when it last changed. This panel models the label mapping. Query policy and proof design govern access to the history.',
      ),
      el(
        'p',
        { className: 'note' },
        'Keep the proof separate from the public labels. A disclosed proof and its public verification key can expose a guessable username to offline checking. See ',
        el('a', { href: 'https://www.rfc-editor.org/rfc/rfc9381.html#section-7.6' }, 'RFC 9381 §7.6'),
        '.',
      ),
      el(
        'div',
        { className: 'controls' },
        el('span', { className: 'ctl' }, el('label', { className: 'ctl-label', for: 'vrf-name' }, 'Username'), nameInput),
        deriveBtn,
        tamperBtn,
      ),
      out,
      observer,
      el(
        'p',
        { className: 'note' },
        'This panel shows only the label mapping — the full VRF construction (hash-to-curve, nonce, challenge) gets its own lab: ',
        el('a', { href: LABS.vrfGate, target: '_blank', rel: 'noopener' }, 'vrf-gate'),
        '.',
      ),
    ),
  );

  renderObserver(null);
}
