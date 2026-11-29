/**
 * Exhibit 5 shows self-monitoring with direct access to the toy's selected log view.
 */

import { bytesToHex } from '../core/bytes';
import { monitorOwnBindings, verifySignedHead } from '../directory/client';
import { bindingLeaf } from '../directory/server';
import { verifyInclusion } from '../merkle/verify';
import { clear, el, liveRegion, short, verdictChip } from './dom';
import { getState } from './state';

export function mountMonitor(container: HTMLElement): void {
  const state = getState();
  const out = liveRegion();
  const auditBtn = el('button', { className: 'btn btn-primary', id: 'monitor-run', type: 'button' }, 'Bob: audit my own key history') as HTMLButtonElement;
  let auditVersion = 0;

  async function audit(): Promise<void> {
    const version = ++auditVersion;
    clear(out);
    const malicious = state.dir.isMalicious;
    // The teaching reconstruction reads the selected view directly.
    const view = 'shadow';
    const bindings = state.dir.viewBindings(view);
    const findings = monitorOwnBindings('bob', bindings, [bytesToHex(state.bob.keys.publicKey)]);
    const sth = await state.dir.signedTreeHead(view);
    if (version !== auditVersion) return;
    if (!verifySignedHead(sth, state.dir.signingPk)) {
      out.append(verdictChip('warn', 'AUDIT INCONCLUSIVE — the signed head did not authenticate'));
      return;
    }

    const ul = el('ul', { className: 'checklist' });
    let allIncluded = findings.length > 0;
    for (const f of findings) {
      const leafProof = await state.dir.inclusionProofFor(view, f.index);
      const included = await verifyInclusion(
        bindingLeaf(bindings[f.index]),
        f.index,
        sth.size,
        leafProof,
        sth.root,
      );
      if (version !== auditVersion) return;
      allIncluded &&= included;
      ul.append(
        el(
          'li',
          { className: f.recognized ? '' : 'check-fail' },
          el(
            'span',
            { className: 'check-label' },
            f.recognized
              ? `epoch ${f.epoch}: ${short(f.keyHex, 18)} — recognized key`
              : `⚠ epoch ${f.epoch}: ${short(f.keyHex, 18)} — unrecognized key`,
          ),
          el(
            'div',
            { className: 'check-detail' },
            `leaf ${f.index} · inclusion proof against the authenticated head: ${included ? 'verifies ✓ · publication established' : 'FAILS ✗'}`,
          ),
        ),
      );
    }

    const verdictSlot = el('div', { className: 'verdict-slot' }, el('p', { className: 'slot-title' }, 'Security verdict'));
    const unfamiliar = findings.filter((f) => !f.recognized);
    if (!allIncluded) {
      verdictSlot.append(verdictChip('warn', 'AUDIT INCONCLUSIVE — no verified history or a required proof failed'));
    } else if (unfamiliar.length > 0) {
      verdictSlot.append(
        verdictChip('warn', `INVESTIGATE — ${unfamiliar.length} unrecognized logged key binding(s)`),
        el(
          'p',
          { className: 'note' },
          'Check authorized devices and rotation history before deciding whether the key was unauthorized. The inclusion evidence establishes publication.',
        ),
      );
    } else {
      verdictSlot.append(
        verdictChip('safe', 'All checked bindings in this view have recognized keys'),
        malicious
          ? el('p', { className: 'note' }, 'The attack is on but the planted key sits in the view served to Alice — run Exhibit 1 first, then audit again.')
          : el('p', { className: 'note' }, 'Turn on the attack in Exhibit 1 and audit again to see what an intrusion looks like.'),
      );
    }

    out.append(
      el('h3', {}, `Bob’s history in the published log (${findings.length} entr${findings.length === 1 ? 'y' : 'ies'})`),
      ul,
      el('div', { className: 'verdict-row' }, verdictSlot),
    );
  }

  auditBtn.addEventListener('click', () => {
    const version = auditVersion + 1;
    void audit().catch(() => {
      if (version === auditVersion) out.replaceChildren(verdictChip('warn', 'AUDIT INCONCLUSIVE — evidence was unavailable'));
    });
  });
  state.onModeChange.push(() => {
    auditVersion++;
    clear(out);
  });

  container.append(
    el(
      'section',
      { className: 'panel', 'aria-labelledby': 'monitor-h' },
      el('h2', { id: 'monitor-h' }, '5 · Monitoring — the attacker must leave a receipt'),
      el(
        'p',
        { className: 'panel-lede' },
        'This button illustrates a recurring check by Bob’s device or a delegated monitor. The exercise can inspect the victim-facing view directly. Real monitors need access to that view and must keep the head and proof alongside independent authorization records.',
      ),
      el('div', { className: 'controls' }, auditBtn),
      out,
    ),
  );
}
