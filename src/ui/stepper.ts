/**
 * Exhibit 3 — CONSISTENCY PROOF STEPPER, byte level. Walks the real RFC 9162
 * verification algorithm (via the traced verifier pinned to verify.ts by
 * test) over two scenarios:
 *   A) an honest append: old root → new root, the proof checks;
 *   B) a forked history: after gossip reveals the main history, no proof can
 *      connect the head Alice accepted to it — the reconstruction mismatches,
 *      byte for byte.
 */

import { bytesToHex, utf8ToBytes } from '../core/bytes';
import { traceConsistency, type ConsistencyTrace } from '../merkle/trace';
import { MerkleLog } from '../merkle/tree';
import { clear, el, hexDiff, liveRegion, short, verdictChip } from './dom';

type Scenario = 'append' | 'fork';

interface Prepared {
  oldSize: number;
  oldRoot: Uint8Array;
  newSize: number;
  newRoot: Uint8Array;
  proof: Uint8Array[];
  trace: ConsistencyTrace;
  oldLabel: string;
  newLabel: string;
}

async function buildScenario(which: Scenario): Promise<Prepared> {
  // Six pre-fork registrations shared by every history.
  const main = new MerkleLog();
  for (const u of ['alice:key1', 'bob:key1', 'carol:key1', 'dave:key1', 'erin:key1', 'frank:key1']) {
    await main.append(utf8ToBytes(u));
  }

  if (which === 'append') {
    const oldRoot = await main.root(6);
    await main.append(utf8ToBytes('grace:key1'));
    return {
      oldSize: 6,
      oldRoot,
      newSize: 7,
      newRoot: await main.root(7),
      proof: await main.proveConsistency(6, 7),
      trace: await traceConsistency(6, oldRoot, 7, await main.root(7), await main.proveConsistency(6, 7)),
      oldLabel: 'example old root (size 6)',
      newLabel: 'example new root (size 7) — an honest append',
    };
  }

  // Fork: shadow history got the forged bob key; main got the real one and
  // then grew. Alice holds the SHADOW head; the server must now connect it to
  // the main history it shows everyone else. It cannot.
  const shadow = main.fork();
  await main.append(utf8ToBytes('bob:key1-rotation-REAL'));
  await shadow.append(utf8ToBytes('bob:key1-rotation-FORGED'));
  await main.append(utf8ToBytes('grace:key1'));

  const aliceHead = await shadow.root(7);
  const mainHead = await main.root(8);
  const proof = await main.proveConsistency(7, 8); // the best proof the server can produce
  return {
    oldSize: 7,
    oldRoot: aliceHead,
    newSize: 8,
    newRoot: mainHead,
    proof,
    trace: await traceConsistency(7, aliceHead, 8, mainHead, proof),
    oldLabel: 'head Alice accepted (size 7 — contains the forged key)',
    newLabel: 'main history’s head (size 8 — the one everyone else sees)',
  };
}

export function mountStepper(container: HTMLElement): void {
  const tableRegion = el('div', { className: 'tracewrap', tabindex: '0', role: 'region', 'aria-label': 'Consistency verification steps' });
  const finalRegion = el('div', { id: 'consistency-result' });
  const proofInputs = el('div', { id: 'consistency-inputs' });
  const statusLine = liveRegion('note');

  const nextBtn = el('button', { className: 'btn btn-primary', id: 'stepper-next', type: 'button' }, 'Next verification step') as HTMLButtonElement;
  const allBtn = el('button', { className: 'btn', id: 'stepper-all', type: 'button' }, 'Run all steps') as HTMLButtonElement;

  const restartBtn = el('button', { className: 'btn', type: 'button' }, 'Restart honest example') as HTMLButtonElement;

  const radioAppend = el('input', { type: 'radio', name: 'scenario', id: 'scn-append', value: 'append', checked: true }) as HTMLInputElement;
  const radioFork = el('input', { type: 'radio', name: 'scenario', id: 'scn-fork', value: 'fork' }) as HTMLInputElement;

  let prepared: Prepared | null = null;
  let scenarioRevision = 0;
  let shown = 0;
  let rows: HTMLTableRowElement[] = [];

  function renderTable(): void {
    clear(tableRegion);
    clear(proofInputs);
    rows = [];
    if (!prepared) return;
    proofInputs.append(
      el('p', { className: 'note' }, 'Full inputs in hexadecimal. The table uses prefixes of these hashes and the running values.'),
      el('dl', { className: 'kv' },
        el('dt', {}, `Old root (${prepared.oldSize} leaves)`),
        el('dd', {}, el('code', {}, bytesToHex(prepared.oldRoot))),
        el('dt', {}, `New root (${prepared.newSize} leaves)`),
        el('dd', {}, el('code', {}, bytesToHex(prepared.newRoot))),
        ...prepared.proof.flatMap((node, index) => [
          el('dt', {}, `Proof node ${index + 1}`),
          el('dd', {}, el('code', {}, bytesToHex(node))),
        ]),
      ),
    );
    const tbody = el('tbody', {});
    prepared.trace.steps.forEach((s, i) => {
      const tr = el(
        'tr',
        { hidden: true, 'data-row': String(i) },
        el('th', { scope: 'row' }, String(i + 1)),
        el('td', {}, s.description),
        el('td', {}, el('code', {}, s.node ? short(bytesToHex(s.node), 16) : '—')),
        el('td', {}, el('code', {}, short(bytesToHex(s.fr), 16))),
        el('td', {}, el('code', {}, short(bytesToHex(s.sr), 16))),
      ) as HTMLTableRowElement;
      rows.push(tr);
      tbody.append(tr);
    });
    tableRegion.append(
      el(
        'table',
        { className: 'trace-table' },
        el(
          'thead',
          {},
          el(
            'tr',
            {},
            el('th', { scope: 'col' }, 'step'),
            el('th', { scope: 'col' }, 'verification operation'),
            el('th', { scope: 'col' }, 'proof node prefix'),
            el('th', { scope: 'col' }, 'fr — old root accumulator prefix'),
            el('th', { scope: 'col' }, 'sr — new root accumulator prefix'),
          ),
        ),
        tbody,
      ),
    );
  }

  function renderFinal(): HTMLElement | null {
    clear(finalRegion);
    if (!prepared) return null;
    const t = prepared.trace;
    const oldCmp = hexDiff(bytesToHex(t.finalFr), bytesToHex(prepared.oldRoot));
    const newCmp = hexDiff(bytesToHex(t.finalSr), bytesToHex(prepared.newRoot));

    finalRegion.append(
      el(
        'div',
        { className: 'verdict-row' },
        el(
          'div',
          { className: 'verdict-slot' },
          el('p', { className: 'slot-title' }, 'rebuilt old root  vs  ' + prepared.oldLabel),
          oldCmp.aNode,
          oldCmp.bNode,
          el(
            'p',
            { className: 'chip chip-neutral' },
            el('span', { className: 'chip-icon', 'aria-hidden': 'true' }, t.frMatchesOld ? '✓' : '✗'),
            t.frMatchesOld ? 'old root reconstructed exactly' : 'MISMATCH — this proof did not reconstruct the old root',
          ),
        ),
        el(
          'div',
          { className: 'verdict-slot' },
          el('p', { className: 'slot-title' }, 'rebuilt new root  vs  ' + prepared.newLabel),
          newCmp.aNode,
          newCmp.bNode,
          el(
            'p',
            { className: 'chip chip-neutral' },
            el('span', { className: 'chip-icon', 'aria-hidden': 'true' }, t.srMatchesNew ? '✓' : '✗'),
            t.srMatchesNew ? 'new root reconstructed exactly' : 'MISMATCH',
          ),
        ),
      ),
    );

    const verdictSlot = el('div', { className: 'verdict-slot' }, el('p', { className: 'slot-title' }, 'What this proves'));
    const verdict = t.valid
      ? verdictChip('safe', 'APPEND PROVEN — the old leaves are an unchanged prefix')
      : verdictChip('warn', 'CONSISTENCY PROOF REJECTED — extension not established');
    verdict.id = 'consistency-verdict';
    verdict.tabIndex = -1;
    verdictSlot.append(verdict);
    if (t.valid) {
      verdictSlot.append(
        el('p', { className: 'note' }, `The ${prepared.oldSize} leaves committed by the old fixture root are the first ${prepared.oldSize} leaves under the new fixture root. This result applies to the two roots supplied.`),
      );
    } else {
      verdictSlot.append(
        el(
          'p',
          { className: 'note' },
          `The verifier fails closed: ${t.failReason}. This fixture supplies two different histories. In a real check, one failed proof does not by itself identify the reason for the mismatch.`,
        ),
      );
    }
    finalRegion.append(el('div', { className: 'verdict-row' }, verdictSlot));
    return verdict;
  }

  async function reset(): Promise<void> {
    const which: Scenario = radioFork.checked ? 'fork' : 'append';
    const revision = ++scenarioRevision;
    prepared = null;
    shown = 0;
    renderTable();
    clear(finalRegion);
    nextBtn.disabled = true;
    allBtn.disabled = true;
    restartBtn.setAttribute('aria-disabled', 'true');
    statusLine.textContent = 'building logs and proof…';
    try {
      const result = await buildScenario(which);
      if (revision !== scenarioRevision) return;
      prepared = result;
    } catch {
      if (revision === scenarioRevision) statusLine.textContent = 'Could not prepare this proof. Restart the honest example or choose a different scenario.';
      return;
    } finally {
      if (revision === scenarioRevision) restartBtn.removeAttribute('aria-disabled');
    }
    renderTable();
    nextBtn.disabled = false;
    allBtn.disabled = false;
    statusLine.textContent =
      which === 'append'
        ? `Ready to reveal: does root(${prepared.oldSize}) extend into root(${prepared.newSize})? Proof has ${prepared.proof.length} nodes.`
        : `Ready to reveal: can the server connect the head it gave Alice to the history it shows everyone else? Proof has ${prepared.proof.length} nodes.`;
  }

  function next(): void {
    if (!prepared || shown >= rows.length) return;
    rows.forEach((r) => r.classList.remove('trace-now'));
    rows[shown].hidden = false;
    rows[shown].classList.add('trace-now');
    shown++;
    if (shown >= rows.length) {
      const active = document.activeElement;
      const verdict = renderFinal();
      nextBtn.disabled = true;
      allBtn.disabled = true;
      statusLine.textContent = 'verification complete — compare the reconstructed roots below.';
      if (active === nextBtn || active === allBtn) verdict?.focus();
    } else {
      statusLine.textContent = `Step ${shown} of ${rows.length} revealed. ${prepared.trace.steps[shown - 1].description}`;
    }
  }

  nextBtn.addEventListener('click', next);
  allBtn.addEventListener('click', () => {
    while (prepared && shown < rows.length) next();
  });
  restartBtn.addEventListener('click', () => {
    if (restartBtn.getAttribute('aria-disabled') === 'true') return;
    radioAppend.checked = true;
    void reset();
  });
  radioAppend.addEventListener('change', () => void reset());
  radioFork.addEventListener('change', () => void reset());

  container.append(
    el(
      'section',
      { className: 'panel', 'aria-labelledby': 'stepper-h' },
      el('h2', { id: 'stepper-h', tabindex: '-1' }, '3 · Consistency proofs, byte by byte'),
      el(
        'p',
        { className: 'panel-lede' },
        'A consistency proof checks that the leaves committed to by the previous root form the beginning of the leaf sequence committed to by the returned root. This stepper compares fixture roots and does not check head signatures. Use Next verification step to reveal one row at a time. The first copies a starting hash. Later rows combine nodes with SHA-256 before the final byte-for-byte comparison. Proof node numbers match the expert list.',
      ),
      el(
        'fieldset',
        { className: 'layers' },
        el('legend', {}, 'Scenario'),
        el('span', { className: 'layer-opt' }, radioAppend, el('label', { for: 'scn-append' }, 'Honest append — proof verifies')),
        el('span', { className: 'layer-opt' }, radioFork, el('label', { for: 'scn-fork' }, 'Forked history — proof fails')),
      ),
      el('div', { className: 'controls' }, nextBtn, allBtn, restartBtn),
      statusLine,
      tableRegion,
      finalRegion,
      el(
        'details',
        { className: 'expert' },
        el('summary', {}, 'Expert view: the algorithm being stepped'),
        proofInputs,
        el(
          'p',
          { className: 'note' },
          'The stepper uses RFC 9162 §2.1.4.2 to check consistency between two fixture roots. For a growing tree, start both running hashes with the old root when the old tree size is a power of two. Otherwise use the first proof node. The tree sizes determine where each remaining proof node is combined. Verification checks both reconstructed roots and that the proof accounts for the new tree size. The stepper uses an instrumented implementation. Agreement tests compare it with the ordinary verifier on every honest size pair through 16 leaves. Separate tests check the ordinary verifier against Certificate Transparency reference vectors.',
        ),
      ),
    ),
  );

  void reset();
}
