/**
 * Exhibit 5 shows self-monitoring with direct access to the toy's selected log view.
 */

import { bytesToHex } from '../core/bytes';
import { monitorOwnBindings, verifySignedHead } from '../directory/client';
import { bindingLeaf, KeyDirectory, sthMessage } from '../directory/server';
import { generateKeyPair } from '../e2ee/box';
import { verifyInclusion } from '../merkle/verify';
import { clear, el, liveRegion, short, verdictChip } from './dom';
import { getState } from './state';

export function mountMonitor(container: HTMLElement): void {
  const state = getState();
  const status = liveRegion();
  status.setAttribute('aria-atomic', 'true');
  const out = el('div');
  const auditBtn = el('button', { className: 'btn btn-primary', id: 'monitor-run', type: 'button' }, 'Bob: audit my own key history') as HTMLButtonElement;
  const rotationBtn = el('button', { className: 'btn', id: 'monitor-rotation', type: 'button' }, 'Audit an authorized rotation');
  const devicesBtn = el('button', { className: 'btn', id: 'monitor-devices', type: 'button' }, 'Audit two authorized devices');
  const unavailableBtn = el('button', { className: 'btn', type: 'button' }, 'Audit with one proof unavailable');
  type AuditScenario = 'selected' | 'rotation' | 'devices' | 'unavailable';
  let auditVersion = 0;

  async function audit(scenario: AuditScenario): Promise<void> {
    const version = ++auditVersion;
    clear(out);
    status.textContent = 'Checking the selected history…';
    let dir = state.dir;
    const originalKey = bytesToHex(state.bob.keys.publicKey);
    const authorization = new Map<string, { status: string; note?: string }>([[originalKey, { status: 'recognized key' }]]);
    if (scenario !== 'selected') {
      dir = new KeyDirectory();
      const secondKey = bytesToHex(generateKeyPair().publicKey);
      const rotated = scenario !== 'devices';
      // This record assigns device status independently of the log.
      authorization.set(originalKey, rotated
        ? { status: 'recognized retired key', note: 'Around 09:10, Bob retired his old phone.' }
        : { status: 'recognized active key · primary device', note: 'Bob kept his phone enrolled.' });
      authorization.set(secondKey, rotated
        ? { status: 'recognized current key', note: 'Around 09:15, Bob enrolled his replacement phone.' }
        : { status: 'recognized active key · secondary device', note: 'Around 10:30, Bob enrolled his tablet.' });
      await dir.register('bob', originalKey);
      await dir.register('bob', secondKey);
    }

    // The teaching reconstruction reads the selected view directly.
    const view = 'shadow';
    const bindings = dir.viewBindings(view);
    const findings = monitorOwnBindings('bob', bindings, [...authorization.keys()]);
    const sth = await dir.signedTreeHead(view);
    if (version !== auditVersion) return;
    if (!verifySignedHead(sth, dir.signingPk)) {
      status.replaceChildren(verdictChip('warn', 'AUDIT INCONCLUSIVE — the signed head did not authenticate'));
      return;
    }

    const ul = el('ul', { className: 'checklist' });
    const verifiedProofs: { leafIndex: number; leafHex: string; proofHex: string[] }[] = [];
    for (const f of findings) {
      if (scenario === 'unavailable' && f.index === 1) {
        ul.append(
          el(
            'li',
            { className: 'check-fail' },
            el('span', { className: 'check-label' }, `epoch ${f.epoch}: publication unverified`),
            el('div', { className: 'check-detail' }, `leaf ${f.index} · inclusion proof unavailable`),
          ),
        );
        continue;
      }
      const leafProof = await dir.inclusionProofFor(view, f.index);
      const leaf = bindingLeaf(bindings[f.index]);
      const included = await verifyInclusion(leaf, f.index, sth.size, leafProof, sth.root);
      if (version !== auditVersion) return;
      if (included) {
        verifiedProofs.push({
          leafIndex: f.index,
          leafHex: bytesToHex(leaf),
          proofHex: leafProof.map(bytesToHex),
        });
      }
      const record = included ? authorization.get(f.keyHex) : undefined;
      ul.append(
        el(
          'li',
          { className: included && f.recognized ? '' : 'check-fail' },
          el(
            'span',
            { className: 'check-label' },
            `epoch ${f.epoch}: ${short(f.keyHex, 18)} — ${included ? (record?.status ?? 'unrecognized key') : 'unverified binding'}`,
          ),
          el(
            'div',
            { className: 'check-detail' },
            `leaf ${f.index} · inclusion proof against the authenticated head: ${included ? 'verifies ✓ · publication established' : 'FAILS ✗'}`,
          ),
          record?.note ? el('div', { className: 'check-detail' }, `Example local note: ${record.note}`) : undefined,
        ),
      );
    }

    const verifiedBindings = verifiedProofs.length;
    const unfamiliar = findings.filter((f) => !f.recognized);
    let verdict: HTMLElement;
    let explanation: string | undefined;
    if (verifiedBindings === 0 || verifiedBindings !== findings.length) {
      verdict = verdictChip('warn', 'AUDIT INCONCLUSIVE — required inclusion evidence is incomplete');
    } else if (unfamiliar.length > 0) {
      verdict = verdictChip('warn', `INVESTIGATE — ${unfamiliar.length} unrecognized logged key binding(s)`);
      explanation = 'Check authorized devices and rotation history before deciding whether the key was unauthorized. The inclusion evidence establishes publication.';
    } else {
      verdict = verdictChip('safe', 'All checked bindings in this view have recognized keys');
      explanation = 'The check covers Bob’s entries in the view supplied to this exercise.';
    }

    out.append(el('h3', {}, `Bob’s bindings in the selected log view (${findings.length} entr${findings.length === 1 ? 'y' : 'ies'})`));
    const treeEntries = sth.size === 1 ? 'tree entry' : 'tree entries';
    const bobBindings = findings.length === 1 ? 'Bob binding' : 'Bob bindings';
    const coverage = el('p', { className: 'note' }, `Authenticated head: ${sth.size} ${treeEntries}. Verified inclusion: ${verifiedBindings} of ${findings.length} ${bobBindings}.`);
    if (scenario === 'unavailable') {
      out.append(el('p', { className: 'note' }, 'This simulated lookup provides an authenticated head and the first inclusion proof. The missing second proof leaves that binding’s publication unverified. The available evidence cannot tell Bob why the proof is missing.'));
    } else if (scenario === 'rotation') {
      out.append(
        el('h4', {}, 'Example key-change notice: Bob’s key changed'),
        el('p', { className: 'note' }, 'A key-change notice prompts Bob to check the new binding against his device and rotation records. If he cannot account for the change, he should investigate before relying on the new key.'),
        el('p', { className: 'note' }, 'The independent authorization record lists the retired and current key. In this exercise, both entries remain available after rotation. The inclusion proofs show what was published. Authorization comes from the separate record.'),
      );
    } else if (scenario === 'devices') {
      out.append(el('p', { className: 'note' }, 'The independent authorization record marks both devices active. A verified inclusion proof establishes publication for that binding under the authenticated head.'));
    }
    out.append(ul);
    if (explanation) out.append(el('p', { className: 'note' }, explanation));
    if (verifiedBindings > 0) {
      const evidence = {
        format: 'key-mirror/classroom-publication/v1',
        directoryPublicKeyHex: bytesToHex(dir.signingPk),
        treeHead: {
          epoch: sth.epoch,
          size: sth.size,
          rootHex: bytesToHex(sth.root),
          signatureHex: bytesToHex(sth.signature),
          signedMessageHex: bytesToHex(sthMessage(sth.epoch, sth.size, sth.root)),
        },
        suppliedBindingCount: findings.length,
        verifiedProofs,
      };
      const json = JSON.stringify(evidence, null, 2);
      out.append(
        el('p', { className: 'note', id: 'monitor-download-scope' }, `This classroom file contains ${verifiedBindings} of ${findings.length} binding proofs. It shows publication under the supplied head. A verifier needs a trusted directory key. Device authorization, freshness, and completeness require separate evidence.`),
        el('p', { className: 'note', id: 'monitor-download-contents' },
          'The JSON file can stay on your device after you close the page. It includes the classroom username and public-key bindings, their inclusion proofs, and the signed tree head. Private keys stay in page memory.'),
        el('a', {
          className: 'btn',
          href: `data:application/json;charset=utf-8,${encodeURIComponent(json)}`,
          download: 'key-mirror-publication.json',
          'aria-describedby': 'monitor-download-contents monitor-download-scope',
        }, verifiedBindings === findings.length
          ? 'Download verified publication evidence'
          : `Download verified evidence for ${verifiedBindings} of ${findings.length} bindings`),
      );
    }
    status.replaceChildren(verdict, coverage);
  }

  function startAudit(scenario: AuditScenario): void {
    const version = auditVersion + 1;
    void audit(scenario).catch(() => {
      if (version === auditVersion) status.replaceChildren(verdictChip('warn', 'AUDIT INCONCLUSIVE — evidence was unavailable'));
    });
  }
  auditBtn.addEventListener('click', () => startAudit('selected'));
  rotationBtn.addEventListener('click', () => startAudit('rotation'));
  devicesBtn.addEventListener('click', () => startAudit('devices'));
  unavailableBtn.addEventListener('click', () => startAudit('unavailable'));
  state.onModeChange.push(() => {
    auditVersion++;
    clear(status);
    clear(out);
  });

  container.append(
    el(
      'section',
      { className: 'panel', 'aria-labelledby': 'monitor-h' },
      el('h2', { id: 'monitor-h', tabindex: '-1' }, '5 · Monitoring — check the available key history'),
      el(
        'p',
        { className: 'panel-lede' },
        'Each button runs one classroom audit. For Bob’s first audit, the lesson supplies the log view served to Alice directly when the directory shows different views. Clients with different views need a separate way to compare evidence. The rotation and two-device examples use separate histories and independent records of the keys Bob authorized. A complete monitor also needs evidence that it received every update it was required to check.',
      ),
      el(
        'p',
        { className: 'note' },
        el('a', { href: 'https://www.rfc-editor.org/rfc/rfc9162.html#section-8.2' }, 'Certificate Transparency monitoring'),
        ' gives one example of the broader job: the monitor checks the signed head, inspects every new entry, and verifies that the updated entries agree with the head. Here, Bob checks the bindings in the supplied view.',
      ),
      el(
        'p',
        { className: 'note' },
        'In ',
        el('a', { href: 'https://datatracker.ietf.org/doc/html/draft-ietf-keytrans-architecture-13#section-4.1' }, 'KEYTRANS contact monitoring'),
        ', the label owner’s client checks regularly in the background for unexpected changes. A client that receives a recently added version checks back later to confirm that the version stayed visible long enough for its owner to check.',
      ),
      el(
        'p',
        { className: 'note' },
        'How far back an audit can go depends on available records and proofs. In ',
        el('a', { href: 'https://www.ndss-symposium.org/wp-content/uploads/2023/02/ndss2023_f545_paper.pdf#page=8' }, 'Parakeet’s secure compaction'),
        ', auditors check which old entries can be removed, and users have time to review obsolete entries before those entries are removed. The classroom log keeps both entries in memory for the exercise.',
      ),
      el(
        'p',
        { className: 'note' },
        'The rotation example starts with a local record of which keys Bob authorized. How a real service authorizes a change depends on its policy. ',
        el('a', { href: 'https://sns.cs.princeton.edu/assets/papers/2015-sec-melara.pdf#page=9' }, 'CONIKS §4.3.2'),
        ' describes a recovery option for users who lose the previous key. Its strict policy requires that key to sign the change, which can block account recovery if the key is lost.',
      ),
      el(
        'p',
        { className: 'note' },
        el('a', { href: 'https://doi.org/10.1145/3319535.3363202' }, 'SEEMless, pp. 1642–1643'),
        ' assumes users can recognize roughly when they changed their keys. These example notes come from Bob’s separate record. The signed head authenticates the tree size and root. Only a binding with a verified inclusion proof has an established position in the tree.',
      ),
      el('div', { className: 'controls' }, auditBtn, rotationBtn, devicesBtn, unavailableBtn),
      status,
      out,
    ),
  );
}
