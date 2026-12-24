/**
 * Exhibit 2 — THE DEFENSE, LAYER BY LAYER. The learner runs the same attack
 * against each defense layer. Layers 0-3 pass every real check while the lie
 * stands; layer 4 (gossip) is where the two histories collide.
 *
 * Verdict separation is the whole design here: the left column shows raw
 * crypto results (neutral ✓/✗), the right column shows the system verdict.
 */

import { bytesToHex } from '../core/bytes';
import { DirectoryClient, gossip } from '../directory/client';
import { LAYER_NAMES, type CheckResult, type DefenseLayer } from '../directory/types';
import { clear, el, hexDiff, liveRegion, verdictChip } from './dom';
import { getState } from './state';

const LAYER_LESSON: Record<DefenseLayer, string> = {
  0: 'Both clients accepted the directory’s replies without running a cryptographic check.',
  1: 'A valid signature authenticates the directory’s statement. It gives no independent evidence that the key is authorized.',
  2: 'Inclusion establishes that a binding appears under the checked tree head. It gives no evidence of a latest binding or a shared history.',
  3: 'At the same tree size, consistency checks root equality and requires an empty proof. For a larger tree, a verified proof establishes an append-only extension of the retained head. The first contact has no earlier head to compare. Freshness needs separate evidence.',
  4: 'Valid signatures authenticate each head. Comparing heads of the same epoch and size can establish agreement or expose a conflict between these two views.',
};

export function mountLadder(container: HTMLElement): void {
  const state = getState();
  const results = liveRegion();
  const anchorNote = liveRegion('note');
  const runBtn = el('button', { className: 'btn btn-primary', id: 'ladder-run', type: 'button' }, 'Run the lookups at this layer') as HTMLButtonElement;
  const forgetBtn = el('button', { className: 'btn', id: 'ladder-forget', type: 'button' }, 'New devices (forget anchors)') as HTMLButtonElement;

  // PERSISTENT clients — they keep the last tree head they accepted across
  // runs, exactly like a real phone. This is what makes layer 3 honest: an
  // Alice who anchored a head BEFORE the attack can later run a consistency
  // check that PASSES against the forked history — her own view was never
  // rewritten — and is lied to anyway.
  let alice = new DirectoryClient('alice', state.dir.signingPk);
  let carol = new DirectoryClient('carol', state.dir.signingPk);
  let resultsRevision = 0;

  function retireResults(): void {
    resultsRevision += 1;
    clear(results);
  }

  function anchorState(): void {
    const a = alice.lastSTH ? `size ${alice.lastSTH.size} (epoch ${alice.lastSTH.epoch})` : 'nothing yet';
    const c = carol.lastSTH ? `size ${carol.lastSTH.size} (epoch ${carol.lastSTH.epoch})` : 'nothing yet';
    anchorNote.textContent = `Anchored tree heads — Alice: ${a} · Carol: ${c}. Layer 2 or higher can save a first authenticated head. Updating an existing anchor requires the consistency check at layer 3 or 4.`;
  }

  const radios: HTMLInputElement[] = [];
  const fields = el('fieldset', { className: 'layers' }, el('legend', {}, 'Defense layer the clients enforce'));
  ([0, 1, 2, 3, 4] as DefenseLayer[]).forEach((n) => {
    const input = el('input', {
      type: 'radio',
      name: 'layer',
      id: `layer-${n}`,
      value: String(n),
      ...(n === 0 ? { checked: true } : {}),
    }) as HTMLInputElement;
    input.addEventListener('change', retireResults);
    radios.push(input);
    fields.append(el('span', { className: 'layer-opt' }, input, el('label', { for: `layer-${n}` }, `${n} — ${LAYER_NAMES[n]}`)));
  });

  function chosenLayer(): DefenseLayer {
    return Number(radios.find((r) => r.checked)?.value ?? 0) as DefenseLayer;
  }

  function checksList(title: string, checks: CheckResult[]): HTMLElement {
    const ul = el('ul', { className: 'checklist' });
    if (checks.length === 0) {
      ul.append(el('li', {}, el('span', { className: 'check-label' }, 'no checks at this layer'), el('div', { className: 'check-detail' }, 'the client accepts whatever the server says')));
    }
    for (const c of checks) {
      ul.append(
        el(
          'li',
          { className: c.ok ? '' : 'check-fail' },
          el('span', { className: 'check-label' }, `${c.skipped ? 'Skipped:' : c.ok ? '✓' : '✗'} ${c.label}`),
          el('div', { className: 'check-detail' }, c.detail),
        ),
      );
    }
    return el('div', { className: 'verdict-slot' }, el('p', { className: 'slot-title' }, title), ul);
  }

  async function run(): Promise<void> {
    retireResults();
    const runRevision = resultsRevision;
    results.textContent = 'Checking the two directory replies…';
    const layer = chosenLayer();
    const malicious = state.dir.isMalicious;

    // Pass each client's anchored size so the server must produce a real
    // consistency proof from the head that client already holds (layer 3).
    const previousAliceSize = alice.lastSTH?.size;
    const resA = await state.dir.lookup('bob', 'shadow', alice.lastSTH?.size ?? null);
    const resC = await state.dir.lookup('bob', 'main', carol.lastSTH?.size ?? null);
    if (runRevision !== resultsRevision) return;
    if (!resA || !resC) throw new Error('A directory reply was unavailable');

    // Publish the new anchors with the result for this selection.
    const checkedAlice = new DirectoryClient(alice.name, state.dir.signingPk);
    const checkedCarol = new DirectoryClient(carol.name, state.dir.signingPk);
    checkedAlice.lastSTH = alice.lastSTH;
    checkedCarol.lastSTH = carol.lastSTH;
    const checksA = await checkedAlice.verify(resA, layer);
    const checksC = await checkedCarol.verify(resC, layer);
    if (runRevision !== resultsRevision) return;
    alice = checkedAlice;
    carol = checkedCarol;
    anchorState();
    clear(results);

    const row1 = el('div', { className: 'verdict-row' });
    row1.append(checksList('Alice’s checks (client-side, real crypto)', checksA));
    row1.append(checksList('Carol’s checks (client-side, real crypto)', checksC));
    results.append(row1);

    // The omniscient lab view — what no single client can see.
    const keyA = resA.binding.keyHex;
    const keyC = resC.binding.keyHex;
    const diff = hexDiff(keyA, keyC);
    const truthSlot = el(
      'div',
      { className: 'verdict-slot' },
      el('p', { className: 'slot-title' }, 'Lab’s omniscient view (no client sees this)'),
      el('span', { className: 'hexlabel' }, 'key handed to Alice'),
      diff.aNode,
      el('span', { className: 'hexlabel' }, 'key handed to Carol'),
      diff.bNode,
    );

    // The verdict — SEPARATE from the checks, per the visual-semantics rule.
    const verdictSlot = el('div', { className: 'verdict-slot' }, el('p', { className: 'slot-title' }, 'Security verdict'));
    const checks = [...checksA, ...checksC];
    const performed = checks.filter((check) => !check.skipped);
    const passed = performed.filter((check) => check.ok).length;
    const checksFailed = passed < performed.length;
    const skipped = checks.length - performed.length;
    const checksSummary = el(
      'p',
      { className: 'chip chip-neutral' },
      el('span', { className: 'chip-icon', 'aria-hidden': 'true' }, !performed.length ? '–' : passed === performed.length ? '✓' : '✗'),
      performed.length ? `${passed}/${performed.length} crypto checks passed` : 'No crypto checks performed',
      skipped ? ` · ${skipped} consistency checks skipped on first contact` : '',
    );

    if (layer === 4) {
      const sthA = resA.sth;
      const sthC = resC.sth;
      const g = gossip(sthA, sthC, state.dir.signingPk);
      const rootDiff = hexDiff(bytesToHex(sthA.root), bytesToHex(sthC.root));
      const gossipSlot = el(
        'div',
        { className: 'verdict-slot' },
        el('p', { className: 'slot-title' }, 'Gossip: Alice and Carol swap signed tree heads'),
        el('p', { className: 'note' }, 'Detection here requires a comparison across the two views. Permanently separated groups can each see an internally consistent history.'),
        el('span', { className: 'hexlabel' }, `Alice’s head (epoch ${sthA.epoch}, size ${sthA.size}) — signature ${g.aSigned ? 'valid ✓' : 'invalid ✗'}`),
        rootDiff.aNode,
        el('span', { className: 'hexlabel' }, `Carol’s head (epoch ${sthC.epoch}, size ${sthC.size}) — signature ${g.bSigned ? 'valid ✓' : 'invalid ✗'}`),
        rootDiff.bNode,
      );
      results.append(el('div', { className: 'verdict-row' }, truthSlot, gossipSlot));

      verdictSlot.append(checksSummary);
      if (g.equivocationProven) {
        verdictSlot.append(
          verdictChip('safe', 'EQUIVOCATION PROVEN — authenticated heads at the same epoch and size have different roots'),
          verdictChip('warn', 'Comparing heads leaves any earlier disclosure in place'),
        );
      } else if (g.outcome === 'match') {
        const agreement = 'Roots match for this pair of authenticated heads';
        verdictSlot.append(checksFailed
          ? el('p', { className: 'chip chip-neutral' }, agreement)
          : verdictChip('safe', agreement));
        verdictSlot.append(el(
          'p',
          { className: 'note' },
          'Agreement here covers these two views at the displayed epoch and size. The classroom checks cover the replies shown. Parakeet certifies the returned directory state with witnesses. Its optional signed-timestamp check gives clients separate evidence of how recent that state is. Device compromise, unprotected backups, and untrusted messaging software remain separate risks.',
        ));
        if (checksFailed) {
          verdictSlot.append(verdictChip('warn', 'LOCAL VERIFICATION FAILED — matching heads cannot substitute for a failed proof or signature check'));
        }
      } else if (g.outcome === 'unauthenticated') {
        verdictSlot.append(verdictChip('warn', 'INCONCLUSIVE — a head did not authenticate'));
      } else {
        verdictSlot.append(verdictChip('warn', 'INCONCLUSIVE — heads differ in epoch or size. Comparing history needs additional consistency evidence.'));
      }
    } else {
      results.append(el('div', { className: 'verdict-row' }, truthSlot));
      verdictSlot.append(checksSummary);
      if (checksFailed) {
        verdictSlot.append(verdictChip('warn', 'LOCAL VERIFICATION FAILED — at least one client rejected its evidence'));
      } else if (malicious) {
        verdictSlot.append(
          verdictChip('alarm', `LIE UNDETECTED at layer ${layer} — Alice accepted the substituted key`),
        );
        if (layer === 3 && previousAliceSize !== undefined) {
          const consistencyCheck = checksA.find((c) => c.label.includes('consistency'));
          if (consistencyCheck?.ok) {
            verdictSlot.append(
              verdictChip('warn', 'Alice’s consistency check passed for her own view'),
              el(
                'p',
                { className: 'note' },
                previousAliceSize === resA.sth.size
                  ? 'Alice’s returned root matches her retained root at the same size. This check covers her own view at that size.'
                  : 'Alice’s returned tree extends her retained tree. This check covers the two heads in her own view.',
              ),
            );
          }
        }
      } else {
        verdictSlot.append(el('p', { className: 'chip chip-neutral' }, 'Both replies contain the same key in this run'));
      }
    }
    verdictSlot.append(el('p', { className: 'note' }, LAYER_LESSON[layer]));
    results.append(el('div', { className: 'verdict-row' }, verdictSlot));
  }

  runBtn.addEventListener('click', () => {
    const revision = resultsRevision + 1;
    void run().catch(() => {
      if (revision !== resultsRevision) return;
      results.replaceChildren(
        verdictChip('warn', 'LOOKUPS INCONCLUSIVE — This run did not complete verification of both replies. Try running the lookups again.'),
      );
    });
  });
  forgetBtn.addEventListener('click', () => {
    alice = new DirectoryClient('alice', state.dir.signingPk);
    carol = new DirectoryClient('carol', state.dir.signingPk);
    retireResults();
    anchorState();
  });
  // Flipping the attack does NOT reset the clients — keeping their anchors is
  // the point. Just clear stale results.
  state.onModeChange.push(retireResults);

  container.append(
    el(
      'section',
      { className: 'panel', 'aria-labelledby': 'ladder-h' },
      el('h2', { id: 'ladder-h', tabindex: '-1' }, '2 · The defense — each layer earned by the attack it fails to stop'),
      el(
        'p',
        { className: 'panel-lede' },
        'Pick how much verification Alice’s and Carol’s clients do, then run their lookups. The directory setting in Exhibit 1 controls which replies they receive. This exhibit checks the directory replies. The separate message exercise shows what happens when Alice uses a returned key.',
      ),
      fields,
      el('div', { className: 'controls' }, runBtn, forgetBtn),
      anchorNote,
      results,
      el(
        'details',
        { className: 'expert' },
        el('summary', {}, 'Expert view: what each artifact actually is'),
        el(
          'p',
          { className: 'note' },
          'The classroom directory scans the log backward and returns the first matching record it finds. A search can inspect every binding. The scan runs inside the directory. For the client, the inclusion proof confirms publication of the returned binding under the signed head. A proof that the directory returned the complete set for a label requires additional evidence.',
        ),
        el(
          'p',
          { className: 'note' },
          'The directory signs the binding with Ed25519 over a domain-separated encoding. At layer 1, each client verifies that signature using the configured directory public key. Layer 2 also checks the signed tree head and an audit path to this binding. Inclusion alone cannot establish that it is the latest version. The lab also omits a freshness check on the head. Layer 3 adds an RFC 6962 consistency proof from the client’s previously accepted head. Layer 4 is out-of-band: the clients compare heads directly, which deployed systems approximate with gossip protocols, third-party auditors, or anonymized head checks. In IETF KEYTRANS the map is a prefix tree over VRF labels with an inclusion proof per epoch; the log-of-roots plays the role the plain log plays here.',
        ),
      ),
    ),
  );

  anchorState();
}
