# Key Mirror

**Key transparency · flat binding log · IETF KEYTRANS comparison**

A key directory that can lie to one user and tell the truth to another, and the append-only Merkle structure plus gossip that makes the lie detectable.

## What It Is

Many end-to-end-encrypted messengers use a server directory to distribute public keys. The sealed box here uses X25519 ECDH, HKDF-SHA-256 and AES-256-GCM. A valid tag verifies the protected message under the selected key. If the server shows Alice a substituted key for Bob while showing Carol the real one, a valid tag still gives Alice no evidence that she selected Bob’s key.

This demo runs that attack first, against real crypto, then rebuilds the defense one layer at a time:

- **RFC 6962 Merkle tree** (hand-rolled, inspectable): leaf/node hashing, audit paths, consistency proofs, and the independent RFC 9162 verifiers — pinned to the canonical Certificate Transparency reference-tree vectors.
- **ed25519 signed tree heads and signed bindings** (@noble/curves).
- **ECVRF-EDWARDS25519-SHA512-TAI** (RFC 9381, hand-rolled over @noble/curves point arithmetic) for label privacy — pinned to all three Appendix B.3 vectors.
- **X25519 + HKDF + AES-GCM** sealed box (RFC 7748 KAT) as the E2EE layer the attack rides on.

Security model: the **directory server is the adversary**. Clients check signatures, inclusion and consistency at the selected defense layer. The gossip exhibit compares two authenticated views, and the separate monitoring exhibit checks the available history for a label. [KEYTRANS Architecture §4](https://datatracker.ietf.org/doc/html/draft-ietf-keytrans-architecture-13#section-4) describes additional duties and deployment models, including follow-up checks for recently observed versions in contact monitoring and signed attestations with a configured maximum lag in third-party auditing. Transparency is **detection, not prevention** — the demo says so in-page, because the attacker really does read the messages sent before detection.

**Not production crypto — a teaching demo.** The lesson generates example keys on each page load. Private keys stay in page memory. In Monitoring, you can save a JSON file with the classroom username and public-key bindings, their inclusion proofs, and the signed tree head.

## Exhibits

1. **The lie** — flip the directory to malicious and step through Alice's lookup, her AES-GCM-sealed message landing on Mallory's key, the re-encrypted forward Bob never questions, and Carol getting the truth. Cryptographic results and the security verdict are rendered separately: every tag verifies *and* the verdict is alarm.
2. **The defense, layer by layer** — compare directory lookups at layers 0–4: bare trust, signed responses, inclusion proofs, consistency proofs and gossip. A client can accept a substituted key even when its local checks pass. A larger tree needs a proof of extension from the retained head. At equal sizes the roots must match and the proof must be empty. Freshness needs separate evidence. Layer 4 compares Alice’s and Carol’s authenticated heads. Different roots at the same epoch and size demonstrate a conflict between those views. The message exercise separately shows the effect of using a returned key.
3. **Consistency proofs, byte by byte** — step the RFC 9162 verifier through an honest append and a fixture with different histories. The panel compares fixture roots without checking signatures. A failed proof means the extension did not verify, and the failure alone does not establish what caused it.
   The stepper uses an instrumented verifier tested for agreement with the ordinary verifier on honest size pairs through 16 leaves. Its verdict applies to the two fixture roots.
4. **Label privacy** — the directory uses its secret VRF key to prove the mapping for a username. Anyone with the username, directory public key and proof can verify the 64-byte output. The display takes its first 24 bits as a teaching slot. The exercise uses the exact UTF-8 of the entered username, including spaces. An empty field produces no proof. A directory client with query access can request a proof for a name. If the proof is shared with others who have the verification key, it can expose a guessable username to offline checking ([RFC 9381 §7.6](https://www.rfc-editor.org/rfc/rfc9381.html#section-7.6)). [KEYTRANS Architecture §8.1](https://datatracker.ietf.org/doc/html/draft-ietf-keytrans-architecture-13#section-8.1) explains that a valid lookup proof can also reveal the version count and approximate last change. [Worked example and field sizes](https://crypto-lab.systemslibrarian.dev/learn/student-corrections/#key-mirror)
5. **Monitoring** — the exercise reads a supplied log view directly. When the simulated directory shows different views, the exercise supplies Bob with the view served to Alice. Deployed clients that receive different views need a separate way to compare signed evidence. It authenticates the tree size and root from the signed head, then reports how many of Bob’s displayed bindings have verified inclusion. A missing proof leaves that binding’s publication unchecked. Download verified publication evidence to retain the signed head, directory public key, exact binding bytes and ordered proofs for the verified rows. Rechecking the file requires a trusted directory key. Device authorization, freshness and completeness require separate evidence. The separate authorized-rotation example recognizes both a retired key and its replacement from a local record independent of the log. The two-device example recognizes two keys that this independent record marks active at the same time. The history proves publication, and the local record supplies device status. [SEEMless](https://doi.org/10.1145/3319535.3363202) discusses keeping a public-key list for a user with multiple devices. An unfamiliar key calls for investigation against independent authorization records.
6. **Challenge** — write a Python program that names the first layer that notices a lying directory.

## When to Use It

- Teaching why E2EE messengers (WhatsApp key transparency, iMessage Contact Key Verification, Signal's key-transparency-based automatic key verification, available since 11 August 2026) need a transparency layer at all.
- Explaining the difference between *authentication* (layer 1), *membership* (layer 2), *append-only history* (layer 3), and *agreement between compared views* (layer 4) — and why each one alone is insufficient.
- Showing what CONIKS/Parakeet/KEYTRANS-lineage systems actually detect, and what they don't.
- **Do NOT use it** as a key-transparency implementation, as a KEYTRANS wire-format reference, or as evidence that any specific deployed system is secure. The Merkle log here is a flat binding log, not KEYTRANS's VRF-addressed prefix tree.

## Live Demo

<https://systemslibrarian.github.io/crypto-lab-key-mirror/> — flip the malicious toggle, run the interception, climb the defense ladder, step the failing fork proof, derive and tamper with a VRF label, and audit Bob's history.

## What Can Go Wrong

- **Local verification covers one view.** Two separately consistent histories can both pass a client’s local checks. Detecting that split requires evidence from both views.
- **Gossip compares views**: clients in disconnected groups may keep different views. Matching authenticated heads of the same epoch and size establish agreement for the pair. Different sizes or epochs need additional evidence. This exercise reports that comparison as inconclusive. Matching heads do not establish device, backup, or client-software security.
- **Past disclosure remains.** Comparing signed heads can expose an earlier discrepancy. It cannot restore the confidentiality of a message already read by the holder of the substituted key.
- **A refused message opening gives no cause on its own.** The classroom records when it deliberately flips a ciphertext bit. An ordinary refusal means the browser returned no plaintext, and calls for a retry or separate diagnosis.
- **Nonce management belongs to the protocol.** The sealed-box exercise samples 96-bit nonces for a short browser session. A deployed AES-GCM protocol must maintain per-key nonce uniqueness across all senders and restarts and bound collision risk if it samples nonces. [NIST SP 800-38D §§8–8.3](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf#page=26)
- **Monitoring requires participation**: each classroom button runs one audit. In [KEYTRANS Contact Monitoring, §4.1](https://datatracker.ietf.org/doc/html/draft-ietf-keytrans-architecture-13#section-4.1), the label owner’s client checks regularly in the background. A client that receives a recently added version checks back later to confirm that it stayed visible long enough for the owner to check. An inclusion proof establishes publication under a signed tree head. Deciding whether Bob authorized the key requires independent device or key-history records. Later verification depends on retaining the signed head and proof. The authorized-rotation example illustrates a notice that prompts the user to check the new binding against the device and rotation record. [Fischer et al., §6.2, p. 1049](https://doi.org/10.56553/popets-2025-0170) discuss uncertainty about when to repeat manual checks in their WhatsApp interview study.
- **Setup and availability are assumed**: the page supplies the directory’s signing key and stores anchors only for the current session. Deployed clients need an authenticated directory key, durable anchor storage, and a way to handle unavailable heads or proofs. Agreement between two heads cannot override a failed local check.
- **Key changes depend on account policy.** The classroom rotation supplies Bob’s authorization record and example device notes with approximate times. The notes come from the local record, while the proofs establish publication under the displayed head. [SEEMless, pp. 1642–1643](https://doi.org/10.1145/3319535.3363202) assumes users can recognize roughly when they changed their keys. [CONIKS §4.3.2](https://sns.cs.princeton.edu/assets/papers/2015-sec-melara.pdf#page=9) contrasts a default policy that allows recovery without a signature from the old key with a strict policy that requires that signature. The strict policy can prevent recovery when the old key is lost.
- **Retention limits historical checks.** The classroom rotation keeps both entries in memory. In [Parakeet’s secure compaction, p. 8](https://www.ndss-symposium.org/wp-content/uploads/2023/02/ndss2023_f545_paper.pdf#page=8), auditors check which old entries can be removed, and users have a window to check their histories before deletion. A later audit is limited to the records and proofs still available.
- **Proofs may be unavailable.** A provider can decline a lookup or withhold a tree head. In the Monitoring exercise, choose **Audit with one proof unavailable**. Bob verifies one binding against the authenticated head, and the missing second proof leaves the audit inconclusive. [CONIKS §6.3](https://www.usenix.org/system/files/conference/usenixsecurity15/sec15-paper-melara.pdf#page=12) discusses denial of service and independent distribution of signed roots. Distribution can help clients obtain signed evidence, while a provider can still refuse to answer a lookup.
- **Trust on first use remains**: the first head is anchored after signature and inclusion checks. A previously anchored head advances only after consistency is checked. Publication in the flat log proves neither that the binding is the latest version nor that the head is recent.

## Real-World Usage

- **WhatsApp** ships key transparency built on its auditable key directory (Parakeet lineage). The [published Parakeet design](https://www.ndss-symposium.org/wp-content/uploads/2023/02/ndss2023_f545_paper.pdf#page=11) gives a read client a witness certificate for the update it serves and an inclusion proof in that certified state (§V-A, “Reading the state”). The optional freshness check uses a median of signed witness timestamps and assumes bounded clock drift so the client can reject an old reply (§V-C). Its model assumes at least one honest auditor verifies each epoch’s update (§III-A). Key Mirror’s clients check the replies they receive under directory-signed heads. The classroom has no independent witnesses or auditors.
- **Signal** offers [automatic key verification](https://signal.org/blog/automatic-key-verification/) (announced 11 August 2026), built on a key transparency log: the app automatically and periodically checks the user's own phone number and username in the log, verifying a connection is initiated from the "View Safety Number" screen, Cloudflare and Trail of Bits serve as independent auditors, and the open-source server was implemented from an earlier draft of the IETF key transparency protocol. The post names no platforms or version numbers.
- **Apple iMessage** Contact Key Verification has devices automatically cross-check the key directory.
- **IETF KEYTRANS** *(approved Internet-Draft (Informational))*. The IESG approved [Key Transparency Architecture, draft-ietf-keytrans-architecture-13](https://datatracker.ietf.org/doc/draft-ietf-keytrans-architecture/) on December 4, 2026 for publication as an Informational RFC. Datatracker state observed 8 December 2026: Active Internet-Draft, IESG state “RFC Ed Queue”, with the RFC Editor listing it as blocked awaiting author input. It is not a published RFC and has no RFC number yet. The document covers the architecture only; the wire protocol is a separate document, [Key Transparency Protocol draft 06](https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/), which remains an active Internet-Draft. Its versioned lookup and proof model goes beyond Key Mirror’s classroom flat binding log.
- **Certificate Transparency** (RFC 6962/9162) is the same machinery pointed at X.509 certificates — CT logs certificates for domain names, KT logs public keys for user identities.

**Standards reviewed 8 December 2026** *(approved Internet-Draft (Informational))*: the KEYTRANS bullet above now gives the Datatracker state observed on that date for draft-ietf-keytrans-architecture-13 instead of the earlier "as of December 6" wording. Approval is not publication: until the RFC Editor publishes it, the architecture remains an Internet-Draft, and the protocol draft is still in progress. Key Mirror is not a KEYTRANS wire-format reference and does not claim conformance to either draft.

**Standards rechecked 11 December 2026.** The [Datatracker](https://datatracker.ietf.org/doc/draft-ietf-keytrans-architecture/) still lists architecture draft -13 in the RFC Editor queue and now reports that it is awaiting reference checking and formatting. The [wire protocol](https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/) remains an active Internet-Draft at revision -06.

**Standards rechecked 14 December 2026.** [Key Transparency Architecture draft -13](https://datatracker.ietf.org/doc/draft-ietf-keytrans-architecture/) remains in the RFC Editor queue. The Datatracker lists its current editor status as “Awaiting Editor Assignment.” The separate [Key Transparency Protocol draft -06](https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/) remains an active Internet-Draft.

**Standards reviewed 15 November 2026:** the Signal references were updated from "Signal's planned KT" to the shipped feature described in Signal's 11 August 2026 post *Introducing Automatic Key Verification*; only what that post states is repeated here.

## How to Run Locally

```bash
npm install
npm run dev        # local dev server
npm test           # 75 unit tests incl. spec KATs and input-boundary controls, and the Python kit's tests
npm run build      # typecheck + production build
npm run test:a11y  # page claims, the Challenge, axe WCAG 2.1 A/AA gate, dark desktop/380px (needs: npx playwright install chromium)
```

Requires Node 20.19+; CI uses Node 22.

## Challenge: Which Layer Detects It?

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-key-mirror/#challenge) lets students write and run Python in the page. It has one exercise, at intermediate level.

| The program receives | It must return |
| --- | --- |
| seven answers of a directory about the key of Bob, each with the log that Alice gets, the log that Carol gets, the entries that Alice saw before, and who signed the answer | a list of seven texts, each the first layer that raises an alarm: `"signature"`, `"inclusion"`, `"consistency"`, `"gossip"`, or `"none"` |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then builds every log with its own Merkle trees, signs the heads and the answers with fresh Ed25519 keys, and lets the client of the exhibits check each answer.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It checks the layers in their order and stops at the first alarm. |
| The starter, which answers `"none"` for everything | none | In every game each layer raises the first alarm at least once. |
| A program that calls a log consistent as long as it did not get shorter | none | In every game an entry is changed or inserted behind Alice's back. |
| The best guess without the facts | at most 1 in 4200 | Each of the five words is right at least once, in a random order. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. In the game, as in the exhibits, gossip compares only heads of the same size.

The rules of the game are in `src/challenge/which-layer-detects-it.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `key-mirror-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Its source is in [`python/`](python/), with its own [README](python/README.md).

## Build & Verify

- **Vitest regression coverage**, including:
  - RFC 6962 Merkle KATs — the CT reference tree: empty-tree hash, all 8 incremental roots, 5 audit-path vectors, 4 consistency-proof vectors (`src/merkle/kat.test.ts`);
  - RFC 9381 Appendix B.3 ECVRF KATs — Examples 16–18 in full (pi, beta, H, and the try-and-increment counter), prove and verify (`src/vrf/ecvrf.test.ts`);
  - RFC 7748 §6.1 X25519 KAT and FIPS 180-4 SHA-256 KATs;
  - strict noncanonical Edwards encoding and exact subgroup-order boundaries, malformed/low-order X25519 rejection and unchanged seed bytes; actual directory signatures independently verified with native WebCrypto, including changed-message and cross-domain rejection;
  - fail-closed rejection tests for every verifier, an attack test proving layers 0–3 pass while views diverge, gossip detection, and monitor findings;
  - the UI stepper's traced verifier pinned to the real verifier (`src/merkle/trace.test.ts`).
  - a historical Google CT inclusion proof at tree size 2,807,499,968 (pinned root, not a fresh service/signature check), independent recursive BigInt proof controls through `Number.MAX_SAFE_INTEGER`, large consistency proofs, and malformed/unsafe input rejection (`src/merkle/large-proofs.test.ts`).

The reusable Number-based inclusion and consistency APIs, and the traced verifier, accept only safe integer sizes and indices (up to `Number.MAX_SAFE_INTEGER`, 2^53−1). Larger RFC uint64 sizes require a different BigInt API; they are rejected here rather than rounded or truncated. Hashes must be 32 bytes and proof containers must be readable arrays, including rejection of sparse or malformed entries.
- **Accessibility gate**: `@axe-core/playwright` scans the production build in the configured **dark** theme at desktop and 380px, with every exhibit driven to its richest (alarm) state; zero WCAG 2.1 A/AA violations required, enforced in CI before deploy.

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 17 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

## Performance

The classroom directory scans its chronological binding array backward until it finds the label. It may examine every record. Clients receive an inclusion proof for the returned record. Proving a complete lookup by label requires additional evidence. [Tomescu et al., pp. 2 and 10](https://aptoslabs.com/pdf/2018-721.pdf) explain the costs of keyed completeness proofs for a chronological Merkle log. In-page proofs are over toy-sized logs (≤ 33 leaves). The offline verifier regression suite also covers large counters without allocating billions of leaves. ECVRF proving is a few curve multiplications; these tests do not measure production-scale log throughput.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Fake-key attacks on messaging key servers.** Tarun Kumar Yadav, Devashish Gosain, Amir Herzberg, Daniel Zappala, Kent E. Seamons. Automatic Detection of Fake Key Attacks in Secure Messaging. Proceedings of the 2022 ACM SIGSAC Conference on Computer and Communications Security, 2022, pp. 3019-3032. [doi:10.1145/3548606.3560588](https://doi.org/10.1145/3548606.3560588). Shows that a malicious or hacked messaging server can hand out fake public keys for man-in-the-middle or impersonation attacks, implements those attacks, and compares automatic client-auditing and key-monitoring defenses: the attack of Exhibit 1 and the kind of check Exhibit 5 runs.
- **Append-only log reference.** B. Laurie, A. Langley, E. Kasper. Certificate Transparency. RFC 6962, 2013. [doi:10.17487/RFC6962](https://doi.org/10.17487/RFC6962). The original Certificate Transparency protocol reference for the Merkle-log comparison.
- **Gossip to detect split log views.** Laurent Chuat, Paweł Szałachowski, Adrian Perrig, Ben Laurie, Eran Messeri. Efficient Gossip Protocols for Verifying the Consistency of Certificate Logs. 2015 IEEE Conference on Communications and Network Security (CNS), 2015, pp. 415-423. [doi:10.1109/cns.2015.7346853](https://doi.org/10.1109/cns.2015.7346853). Proposes gossip protocols with which clients detect a Certificate Transparency log that behaves inconsistently, the role layer 4 of Exhibit 2 plays when Alice and Carol compare their signed heads.
- **Original VRF paper.** Silvio Micali, Michael Rabin, Salil Vadhan. Verifiable Random Functions. 40th Annual Symposium on Foundations of Computer Science (FOCS), IEEE, 1999, pp. 120-130. [doi:10.1109/sffcs.1999.814584](https://doi.org/10.1109/sffcs.1999.814584). Defines the verifiable random function, whose keyholder can prove that one output is correct while the outputs at other inputs stay unpredictable; Exhibit 4 publishes such an output as the label for a username.
- **Zone enumeration and a keyed-hash defense.** Sharon Goldberg, Moni Naor, Dimitrios Papadopoulos, Leonid Reyzin, Sachin Vasant, Asaf Ziv. NSEC5: Provably Preventing DNSSEC Zone Enumeration. Network and Distributed System Security Symposium (NDSS), 2015. [doi:10.14722/ndss.2015.23211](https://doi.org/10.14722/ndss.2015.23211). Explains how a few online DNSSEC queries followed by an offline dictionary attack reveal which names a zone holds, and replaces the NSEC3 hash with an RSA-based keyed hash: the offline-enumeration problem that Exhibit 4's VRF labels address.
- **Key-transparency construction.** Melissa Chase, Apoorvaa Deshpande, Esha Ghosh, Harjasleen Malvai. SEEMless: Secure End-to-End Encrypted Messaging with less Trust. Proceedings of the 2019 ACM SIGSAC Conference on Computer and Communications Security, 2019, pp. 1639-1656. [doi:10.1145/3319535.3363202](https://doi.org/10.1145/3319535.3363202). Published construction reference for a directory that supports consistent key lookup.
- **Production key-transparency design.** Harjasleen Malvai, Lefteris Kokoris-Kogias, Alberto Sonnino, Esha Ghosh, Ercan Ozturk, Kevin Lewi, Sean Lawlor. Parakeet: Practical Key Transparency for End-to-End Encrypted Messaging. Network and Distributed System Security Symposium (NDSS), 2023. [doi:10.14722/ndss.2023.24545](https://doi.org/10.14722/ndss.2023.24545). Describes a production-grade key-transparency system: a privacy-preserving commitment to the username-to-key store, a consensusless protocol that distributes consistent commitments to users, and compaction for a log that keeps growing; the page's scope notes compare its read protocol with this classroom directory.
- **User understanding of transparency.** Konstantin Fischer, Markus Keil, Annalina Buckmann, M. Angela Sasse. "If You Want to Encrypt It Really, Really Hardcore...": User Perceptions of Key Transparency in WhatsApp. Proceedings on Privacy Enhancing Technologies, 2025, pp. 1039-1054. [doi:10.56553/popets-2025-0170](https://doi.org/10.56553/popets-2025-0170). The empirical paper on how users interpret key-transparency assurances.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Merkle Proofs](https://systemslibrarian.github.io/crypto-lab-merkle-proofs/)
- [VRF Gate](https://systemslibrarian.github.io/crypto-lab-vrf-gate/)
- [PKI Chain](https://systemslibrarian.github.io/crypto-lab-pki-chain/)
- [X3DH Wire](https://systemslibrarian.github.io/crypto-lab-x3dh-wire/)
- [Merkle Vault](https://systemslibrarian.github.io/crypto-lab-merkle-vault/)
- [MLS Group](https://systemslibrarian.github.io/crypto-lab-mls-group/)

<!-- END GENERATED RELATED DEMOS -->
