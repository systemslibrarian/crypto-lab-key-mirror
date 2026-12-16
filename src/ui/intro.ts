/** Plain-language on-ramp — zero math, before any hex (§2 pedagogy standard). */

import { el } from './dom';

export function mountIntro(container: HTMLElement): void {
  container.append(
    el(
      'section',
      { className: 'panel', 'aria-labelledby': 'intro-h' },
      el('h2', { id: 'intro-h' }, 'What is key transparency?'),
      el(
        'p',
        { className: 'panel-lede' },
        'In this directory-based example, your phone asks the app’s server: ',
        el('em', {}, '“what is this person\'s public key?”'),
        ' Your phone uses that public key to prepare an encrypted message for the holder of the matching private key. The phone needs separate evidence that the public key belongs to your friend.',
      ),
      el(
        'p',
        { className: 'panel-lede' },
        'A transparency-enabled client checks that a binding is backed by a cryptographically verifiable directory. Merkle proofs can establish inclusion or append-only growth in one view. To detect different views, clients or auditors need comparable evidence from the affected views and must retain it for later verification.',
      ),
      el(
        'p',
        { className: 'note' },
        'This lab runs the attack first, then rebuilds the defense one layer at a time — every proof below is a real SHA-256 Merkle computation checked by a real verifier, and every signature is real ed25519. Not production crypto: a teaching demo.',
      ),
    ),
  );
}
