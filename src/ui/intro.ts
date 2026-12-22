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
        'Your phone already encrypts messages in this example. Key transparency adds verifiable evidence about the contact’s public key in the directory. Merkle proofs can establish inclusion or append-only growth in one view. To detect different views, clients or auditors need comparable evidence from the affected views and must retain it for later verification.',
      ),
      el(
        'p',
        { className: 'note' },
        'The log uses SHA-256 for its Merkle proofs and Ed25519 for signatures. The label-privacy exhibit shows a separate proof for a verifiable random function. Both are classroom examples.',
      ),
    ),
  );
}
