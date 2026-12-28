/**
 * Claims spec — asserts the load-bearing states this page CLAIMS, against the
 * page's own computed output rather than hardcoded expectations wherever a
 * cross-check is possible:
 *
 *  - Exhibit 1: the equivocation is real (the key Alice is handed differs from
 *    Carol's, and matches the flagged Mallory row), the two ledgers carry
 *    different Merkle roots, the verdict tracks the run, and the crypto
 *    counters are internally consistent (agreements = seals + opens, tags
 *    verified = logged tag-valid lines).
 *  - Exhibit 2: at layers 0-3 every crypto check passes AND the lie stands —
 *    the checks summary "N/M passed" is checked against the rendered checklist,
 *    not asserted. At layer 4 gossip proves equivocation.
 *  - Exhibit 3: the trace row count equals the proof-node count the page
 *    reported; the honest append reconstructs both roots byte-identically
 *    (zero diff spans) and the fork does not, with the reason stated.
 *  - Exhibit 4: the displayed tree slot is recomputed here from the displayed
 *    beta; proof/label lengths match RFC 9381 sizes; tamper is rejected.
 *  - Exhibit 5: the entry-count heading matches the rendered rows, and the
 *    "N planted" verdict matches the number of unrecognised rows.
 */
import { expect, test, type Locator, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

/** Number rendered inside the first element matching `sel`, via a regex group. */
async function num(root: Page | Locator, sel: string, re: RegExp): Promise<number> {
  const text = (await root.locator(sel).first().innerText()).replace(/\s+/g, ' ');
  const m = text.match(re);
  expect(m, `no match for ${re} in: ${text}`).not.toBeNull();
  return Number(m![1]);
}

async function setToggles(page: Page, opts: { malicious: boolean; tamper: boolean }): Promise<void> {
  const evil = page.locator('#evil-toggle');
  const tamper = page.locator('#tamper-toggle');
  if ((await evil.isChecked()) !== opts.malicious) await evil.setChecked(opts.malicious);
  await expect(page.locator('.ledger-shadow')).toHaveCount(opts.malicious ? 1 : 0);
  if ((await tamper.isChecked()) !== opts.tamper) await tamper.setChecked(opts.tamper);
  // reset() rebuilds the step list; malicious runs have 7 steps, honest 5.
  await expect(page.locator('.steps li')).toHaveCount(opts.malicious ? 7 : 5);
}

async function runAttack(page: Page, opts: { malicious: boolean; tamper: boolean }): Promise<void> {
  await setToggles(page, opts);
  await page.locator('#attack-run').click();
  await expect(page.locator('#attack-step')).toBeDisabled();
  await expect(page.locator('.verdict-row .chip').first()).toBeVisible();
}

/** The short-form key hex the page prints in an actor's log line. */
async function keyFromLog(page: Page, actor: string): Promise<string> {
  const line = await page.locator(`ul[aria-label="${actor}"] li`).first().innerText();
  const m = line.match(/bob’s key is ([0-9a-f]+…?)/);
  expect(m, `no key in ${actor} log line: ${line}`).not.toBeNull();
  return m![1];
}

// ---------------------------------------------------------------- Exhibit 1

test('exhibit 1 — honest directory: one ledger, one key, CONSISTENT verdict', async ({ page }) => {
  await page.goto('.');
  await expect(page.locator('.cl-hero-title')).toHaveText('Key Mirror');
  await runAttack(page, { malicious: false, tamper: false });

  // One ledger only, and the page says so.
  await expect(page.locator('.ledger:not(#challenge *)')).toHaveCount(1);
  await expect(page.locator('.ledger h3')).toHaveText('The directory’s ledger (one for everyone)');
  await expect(page.locator('.row-lie')).toHaveCount(0);

  // The two lookups returned the SAME key — compared, not assumed.
  expect(await keyFromLog(page, 'Alice’s view')).toBe(await keyFromLog(page, 'Carol’s view'));

  await expect(page.locator('.chip-ok')).toContainText(
    'CONSISTENT — one ledger, one truth, both users encrypted to Bob',
  );
  await expect(page.locator('.verdict-row')).not.toContainText('INTERCEPTED');
});

test('exhibit 1 — malicious directory: two ledgers, two roots, two answers, INTERCEPTED verdict', async ({
  page,
}) => {
  await page.goto('.');
  await runAttack(page, { malicious: true, tamper: false });

  // Two ledgers, and their Merkle roots are genuinely different (the fork).
  await expect(page.locator('.ledger:not(#challenge *)')).toHaveCount(2);
  const roots = await page.locator('.ledger-root').allInnerTexts();
  expect(roots).toHaveLength(2);
  expect(roots[0]).not.toBe(roots[1]);

  // The lie is flagged in the shadow ledger, and the key Alice was handed is
  // exactly that flagged key — and NOT the key Carol was handed.
  const lieRow = page.locator('.ledger-shadow .row-lie');
  await expect(lieRow).toHaveCount(1);
  await expect(lieRow).toContainText('Mallory’s key');
  const lieKey = (await lieRow.locator('code').innerText()).trim();

  const aliceKey = await keyFromLog(page, 'Alice’s view');
  const carolKey = await keyFromLog(page, 'Carol’s view');
  expect(aliceKey).toBe(lieKey);
  expect(aliceKey).not.toBe(carolKey);

  // Carol's key is the one in the honest ledger for bob.
  const honestBobKey = (
    await page.locator('.ledger:not(.ledger-shadow) tbody tr', { hasText: 'bob' }).last().locator('code').innerText()
  ).trim();
  expect(carolKey).toBe(honestBobKey);

  await expect(page.locator('.chip-alarm')).toContainText(
    'INTERCEPTED, UNDETECTED — Alice encrypted to the attacker',
  );
  // Mallory really read the plaintext Alice typed.
  await expect(page.locator('ul[aria-label="Mallory’s view"]')).toContainText(
    'decrypted Alice’s message: “Bob — meet at the old bridge, 9pm. —A”',
  );
  // ...and Bob received that same plaintext, none the wiser.
  await expect(page.locator('ul[aria-label="Bob’s view"]')).toContainText(
    'received: “Bob — meet at the old bridge, 9pm. —A”',
  );
});

for (const malicious of [false, true]) {
  test(`exhibit 1 — crypto counters are internally consistent (${malicious ? 'malicious' : 'honest'})`, async ({
    page,
  }) => {
    await page.goto('.');
    await runAttack(page, { malicious, tamper: false });

    const chip = page.locator('.verdict-slot', { hasText: 'Cryptographic results' }).locator('.chip');
    const chipText = await chip.innerText();
    const m = chipText.match(/All (\d+) AES-GCM tags? verified · (\d+) X25519 agreements? completed/);
    expect(m, `unexpected crypto chip: ${chipText}`).not.toBeNull();
    const tags = Number(m![1]);
    const agreements = Number(m![2]);

    // Every verified tag left a "tag: valid" line in some actor's log.
    const validLines = await page.locator('.msg-meta', { hasText: 'AES-GCM tag: valid' }).count();
    expect(tags).toBe(validLines);

    // Every X25519 agreement is either a seal (one per encrypted hop drawn in
    // the flow diagram) or an open (one per tag verified). Parts sum to whole.
    const seals = await page.locator('.flow-edge').count();
    expect(seals).toBe(malicious ? 3 : 2);
    expect(agreements).toBe(seals + tags);
  });
}

for (const malicious of [false, true]) {
  test(`exhibit 1 — bit-flip in transit is caught by the tag (${malicious ? 'malicious' : 'honest'})`, async ({
    page,
  }) => {
    await page.goto('.');
    await runAttack(page, { malicious, tamper: true });

    const cryptoChip = page.locator('.verdict-slot', { hasText: 'Cryptographic results' }).locator('.chip');
    const text = await cryptoChip.innerText();
    const m = text.match(/(\d+) of (\d+) message openings were refused \(([^)]+)\)/);
    expect(m, `expected a failure chip, got: ${text}`).not.toBeNull();
    const failed = Number(m![1]);
    const total = Number(m![2]);
    const who = m![3];
    expect(failed).toBe(1);
    expect(failed).toBeLessThan(total);
    // The victim of the flipped bit is whoever held the key Alice sealed to.
    expect(who).toBe(malicious ? 'Mallory' : 'Bob');

    // And the verdict says tamper, not "all clear".
    await expect(page.locator('.chip-warn').first()).toContainText(
      'TAMPER EXERCISE — the changed ciphertext was refused',
    );
    await expect(page.locator('.verdict-row')).toContainText('The exercise changed one bit');
    await expect(page.locator('.verdict-row')).not.toContainText('INTERCEPTED, UNDETECTED');

    // The opening refused without exposing plaintext.
    await expect(page.locator('.actors')).toContainText('decryption REJECTED');
    await expect(page.locator('.msg-meta', { hasText: 'No plaintext was returned' }).first()).toBeVisible();
  });
}

// ---------------------------------------------------------------- Exhibit 2

/** Reconcile the ladder's "N/M crypto checks passed" chip against the checklist it rendered. */
async function assertChecksSummaryConsistent(page: Page): Promise<{ passed: number; total: number }> {
  // Since 300bee4 a layer that enforces nothing says "No crypto checks performed"
  // instead of "0/0 crypto checks passed"; both are reconciled with the checklist.
  const chipText = await page.locator('.chip-neutral', { hasText: /crypto checks (passed|performed)/ }).innerText();
  let passed = 0;
  let total = 0;
  if (!chipText.includes('No crypto checks performed')) {
    const m = chipText.match(/(\d+)\/(\d+) crypto checks passed/);
    expect(m, `unexpected summary chip: ${chipText}`).not.toBeNull();
    passed = Number(m![1]);
    total = Number(m![2]);
  }

  const labels = await page.locator('.checklist .check-label').allInnerTexts();
  const real = labels.filter((t) => t.startsWith('✓') || t.startsWith('✗'));
  const ok = real.filter((t) => t.startsWith('✓'));
  expect(total).toBe(real.length);
  expect(passed).toBe(ok.length);
  return { passed, total };
}

test('exhibit 2 — layers 0-3: every crypto check passes and the lie survives all of them', async ({ page }) => {
  await page.goto('.');
  await setToggles(page, { malicious: true, tamper: false });

  for (const layer of [0, 1, 2, 3]) {
    await page.locator(`#layer-${layer}`).check();
    await page.locator('#ladder-run').click();
    await expect(page.locator('.chip-alarm')).toContainText(
      `LIE UNDETECTED at layer ${layer} — Alice accepted the substituted key`,
    );

    const { passed, total } = await assertChecksSummaryConsistent(page);
    // The thesis: nothing failed, and the lie stood anyway.
    expect(passed).toBe(total);
    // 2 clients x {0, 1, 3, 4} checks enforced at layers 0..3.
    expect(total).toBe([0, 1, 3, 4][layer] * 2);
    // Only layer 0 enforces nothing; from layer 1 up a 0/0 summary means the checks stopped running.
    if (layer >= 1) expect(total).toBeGreaterThan(0);
    await expect(page.locator('.chip-neutral', { hasText: /crypto checks/ })).toContainText(
      layer === 0 ? 'No crypto checks performed' : `${total}/${total} crypto checks passed`,
    );

    // The omniscient view shows the two keys really differ at every layer.
    const omni = page.locator('.verdict-slot', { hasText: 'omniscient view' });
    expect(await omni.locator('.hex-diff').count()).toBeGreaterThan(0);
  }
});

test('exhibit 2 — layer 4 gossip proves equivocation from two validly signed heads', async ({ page }) => {
  await page.goto('.');
  await setToggles(page, { malicious: true, tamper: false });
  await page.locator('#layer-4').check();
  await page.locator('#ladder-run').click();

  const gossipSlot = page.locator('.verdict-slot', { hasText: 'Gossip: Alice and Carol swap signed tree heads' });
  const heads = await gossipSlot.locator('.hexlabel').allInnerTexts();
  expect(heads).toHaveLength(2);
  // Both heads are validly signed — the directory cannot disown either.
  for (const h of heads) expect(h).toContain('signature valid ✓');
  // Same epoch and size...
  const epochs = heads.map((h) => h.match(/epoch (\d+), size (\d+)/)!.slice(1).join('/'));
  expect(epochs[0]).toBe(epochs[1]);
  // ...different roots.
  expect(await gossipSlot.locator('.hex-diff').count()).toBeGreaterThan(0);

  await expect(page.locator('.chip-ok')).toContainText(
    'EQUIVOCATION PROVEN — authenticated heads at the same epoch and size have different roots',
  );
  await expect(page.locator('.chip-warn')).toContainText(
    'Comparing heads leaves any earlier disclosure in place',
  );
  // Every client-side check still passed; gossip is what caught it.
  // Checks must actually run here: 2 clients x (binding sig, head sig, inclusion);
  // consistency is skipped on first contact. A 0/0 chip would fail this.
  const { passed, total } = await assertChecksSummaryConsistent(page);
  expect(total).toBe(6);
  expect(passed).toBe(total);
  await expect(page.locator('.chip-neutral', { hasText: 'crypto checks' })).toContainText('6/6 crypto checks passed');
});

test('exhibit 2 — honest directory: no equivocation at any layer', async ({ page }) => {
  await page.goto('.');
  await setToggles(page, { malicious: false, tamper: false });
  for (const layer of [0, 2, 4]) {
    await page.locator(`#layer-${layer}`).check();
    await page.locator('#ladder-run').click();
    if (layer === 4) {
      await expect(page.locator('.chip-ok')).toContainText('Roots match for this pair of authenticated heads');
    } else {
      await expect(page.getByText('Both replies contain the same key in this run')).toBeVisible();
    }
    await expect(page.locator('#ladder-run').locator('..').locator('..')).not.toContainText('LIE UNDETECTED');
    // Both users got byte-identical keys.
    const omni = page.locator('.verdict-slot', { hasText: 'omniscient view' });
    expect(await omni.locator('.hex-diff').count()).toBe(0);
  }
});

test('exhibit 2 — an anchored client sees consistency PASS across the fork', async ({ page }) => {
  await page.goto('.');
  // Anchor Alice on an honest head first.
  await setToggles(page, { malicious: false, tamper: false });
  await page.locator('#layer-3').check();
  await page.locator('#ladder-run').click();
  await expect(page.locator('.note', { hasText: 'Anchored tree heads' })).toContainText('Alice: size');

  // Now turn the directory malicious and re-run at the same layer.
  await setToggles(page, { malicious: true, tamper: false });
  await page.locator('#ladder-run').click();

  await expect(page.locator('.chip-warn')).toContainText('Alice’s consistency check passed for her own view');
  await expect(
    page.locator('.verdict-slot', { hasText: 'Alice’s checks' }).locator('.checklist'),
  ).toContainText('✓ Merkle consistency proof');
  // Both clients are anchored, so all four layer-3 checks run for each: 8, none skipped.
  const { passed, total } = await assertChecksSummaryConsistent(page);
  expect(total).toBe(8);
  expect(passed).toBe(total);
  await expect(page.locator('.chip-alarm')).toContainText('LIE UNDETECTED at layer 3');
});

// ---------------------------------------------------------------- Exhibit 3

test('exhibit 3 — honest append reconstructs both roots byte-for-byte', async ({ page }) => {
  await page.goto('.');
  await page.locator('#scn-append').check();
  await expect(page.locator('#stepper-all')).toBeEnabled();

  // The page states the proof size; the trace must have exactly that many steps.
  const nodes = await num(page, '.panel:has(#stepper-all) .note', /Proof has (\d+) nodes/);
  await page.locator('#stepper-all').click();
  await expect(page.locator('.trace-table tbody tr')).toHaveCount(nodes);

  await expect(page.locator('.chip-ok')).toContainText('APPEND PROVEN — the old leaves are an unchanged prefix');
  await expect(page.locator('.chip-neutral', { hasText: 'old root reconstructed exactly' })).toBeVisible();
  await expect(page.locator('.chip-neutral', { hasText: 'new root reconstructed exactly' })).toBeVisible();
  // Byte-level honesty: nothing differs.
  expect(await page.locator('.verdict-slot:has-text("rebuilt old root") .hex-diff').count()).toBe(0);
  expect(await page.locator('.verdict-slot:has-text("rebuilt new root") .hex-diff').count()).toBe(0);
});

test('exhibit 3 — forked history fails closed, and says which root did not match', async ({ page }) => {
  await page.goto('.');
  await page.locator('#scn-fork').check();
  await expect(page.locator('#stepper-all')).toBeEnabled();

  const nodes = await num(page, '.panel:has(#stepper-all) .note', /Proof has (\d+) nodes/);
  await page.locator('#stepper-all').click();
  await expect(page.locator('.trace-table tbody tr')).toHaveCount(nodes);

  await expect(page.getByText('CONSISTENCY PROOF REJECTED — extension not established')).toBeVisible();
  await expect(page.locator('.chip-neutral', { hasText: 'MISMATCH — this proof did not reconstruct the old root' })).toBeVisible();
  // The stated reason is the real failReason from the verifier.
  await expect(page.locator('.note', { hasText: 'The verifier fails closed' })).toContainText(
    'reconstructed old root does not match the root the client already holds',
  );
  // The rebuilt OLD root really differs from the head Alice holds.
  expect(await page.locator('.verdict-slot:has-text("rebuilt old root") .hex-diff').count()).toBeGreaterThan(0);
});

test('exhibit 3 — stepping one row at a time reaches the same verdict', async ({ page }) => {
  await page.goto('.');
  await page.locator('#scn-append').check();
  await expect(page.locator('#stepper-next')).toBeEnabled();
  const rows = await page.locator('.trace-table tbody tr').count();
  expect(rows).toBeGreaterThan(0);
  for (let i = 0; i < rows; i++) await page.locator('#stepper-next').click();
  await expect(page.locator('#stepper-next')).toBeDisabled();
  await expect(page.locator('.chip-ok')).toContainText('APPEND PROVEN');
});

// ---------------------------------------------------------------- Exhibit 4

test('exhibit 4 — the tree slot the page shows is the one its own beta implies', async ({ page }) => {
  await page.goto('.');
  await page.locator('#vrf-derive').click();

  // Exhibit 3's stepper also shows a .kv list, so read the one in the VRF exhibit.
  const dd = page.locator('section[aria-labelledby="vrf-h"] .kv dd code');
  const slot = Number(await dd.nth(1).innerText());
  const beta = (await dd.nth(2).innerText()).trim();
  const pi = (await dd.nth(3).innerText()).trim();

  // RFC 9381 sizes, as the page labels them.
  expect(beta).toMatch(/^[0-9a-f]{128}$/);
  expect(pi).toMatch(/^[0-9a-f]{160}$/);

  // Recompute the projection the page documents: first 3 bytes of beta.
  const expected =
    (parseInt(beta.slice(0, 2), 16) << 16) | (parseInt(beta.slice(2, 4), 16) << 8) | parseInt(beta.slice(4, 6), 16);
  expect(slot).toBe(expected);

  await expect(page.locator('.chip-neutral', { hasText: 'ECVRF_verify(pk, α, π)' })).toContainText('valid');
  await expect(page.locator('.chip-neutral', { hasText: 'ECVRF_verify(pk, α, π)' })).not.toContainText('INVALID');
});

test('exhibit 4 — the observer list counts and sorts what it claims', async ({ page }) => {
  await page.goto('.');
  // Before deriving: the 22 seeded accounts.
  const baseline = await num(page, 'h3:has-text("What an observer sees")', /sees: (\d+) opaque labels/);
  expect(await page.locator('.label-list li').count()).toBe(baseline);

  // The proof for an unlisted name does not add a published directory entry.
  await page.locator('#vrf-name').fill('zaphod');
  await page.locator('#vrf-derive').click();
  const after = await num(page, 'h3:has-text("What an observer sees")', /sees: (\d+) opaque labels/);
  expect(after).toBe(baseline);
  const rows = await page.locator('.label-list li code').allInnerTexts();
  expect(rows).toHaveLength(after);

  await expect(page.locator('.label-mine')).toHaveCount(0);
  await expect(page.getByText('This username has no row in the classroom catalog.', { exact: false })).toBeVisible();

  // The page claims rows are sorted by label (tree order). Check it.
  const labels = rows.map((r) => r.match(/label ([0-9a-f]+)/)![1]);
  expect(labels).toEqual([...labels].sort());

  await page.locator('#vrf-name').fill('carol');
  await expect(page.locator('#vrf-tamper')).toBeDisabled();
  await expect(page.getByText('Username changed. Derive a label for the current name.')).toBeVisible();
  await expect(page.locator('.label-mine')).toHaveCount(0);
  await page.locator('#vrf-derive').click();
  expect(await num(page, 'h3:has-text("What an observer sees")', /sees: (\d+) opaque labels/)).toBe(baseline);
  await expect(page.locator('.label-mine')).toHaveCount(1);
  await expect(page.locator('.label-mine')).toContainText('label proved by the directory');
  const accessibility = await new AxeBuilder({ page })
    .include('section[aria-labelledby="vrf-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(accessibility.violations).toEqual([]);
});

test('exhibit 4 — one flipped bit in the proof is rejected', async ({ page }) => {
  await page.goto('.');
  await expect(page.locator('#vrf-tamper')).toBeDisabled();
  await page.locator('#vrf-derive').click();
  await expect(page.locator('#vrf-tamper')).toBeEnabled();
  await page.locator('#vrf-tamper').click();

  await expect(page.locator('.chip-neutral', { hasText: 'ECVRF_verify on the tampered proof' })).toContainText(
    'INVALID',
  );
  await expect(page.locator('.chip-ok', { hasText: 'REJECTED' })).toContainText(
    'REJECTED — the modified proof failed verification',
  );
  await expect(page.locator('.slot-title', { hasText: 'You flipped bit 0 of byte 40' })).toBeVisible();
});

// ---------------------------------------------------------------- Exhibit 5

test('exhibit 5 — honest log: the audit recognizes every verified binding', async ({ page }) => {
  await page.goto('.');
  await setToggles(page, { malicious: false, tamper: false });
  await page.locator('#monitor-run').click();

  const panel = page.locator('section[aria-labelledby="monitor-h"]');
  await expect(panel.getByRole('heading', { level: 2 })).toContainText('check the available key history');
  const claimed = await num(panel, 'h3', /selected log view \((\d+) entr/);
  await expect(panel.locator('.checklist li')).toHaveCount(claimed);
  await expect(panel.locator('.check-fail')).toHaveCount(0);
  // Every inclusion proof really verified.
  const details = await panel.locator('.check-detail').allInnerTexts();
  expect(details).toHaveLength(claimed);
  for (const d of details) expect(d).toContain('verifies ✓');

  await expect(page.locator('.chip-ok')).toContainText('All checked bindings in this view have recognized keys');
  const scan = await new AxeBuilder({ page }).include('section[aria-labelledby="monitor-h"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('exhibit 5 — malicious log: the planted key is found, with its inclusion proof', async ({ page }) => {
  await page.goto('.');
  await setToggles(page, { malicious: true, tamper: false });
  await page.locator('#monitor-run').click();

  const panel = page.locator('section[aria-labelledby="monitor-h"]');
  const claimed = await num(panel, 'h3', /selected log view \((\d+) entr/);
  await expect(panel.locator('.checklist li')).toHaveCount(claimed);

  // The verdict's planted count must equal the number of unrecognised rows.
  const planted = await panel.locator('.check-fail').count();
  expect(planted).toBeGreaterThan(0);
  const verdict = await panel.locator('.chip-warn').innerText();
  const m = verdict.match(/INVESTIGATE — (\d+) unrecognized logged key binding/);
  expect(m, `unexpected verdict: ${verdict}`).not.toBeNull();
  expect(Number(m![1])).toBe(planted);
  // ...and the recognised rows account for the rest.
  expect(claimed - planted).toBe(await panel.locator('.checklist li:not(.check-fail)').count());

  await expect(panel.locator('.check-fail .check-label')).toContainText('unrecognized key');
  // The receipt: the planted entry's own inclusion proof verifies against the signed root.
  await expect(panel.locator('.check-fail .check-detail')).toContainText('verifies ✓');
  await expect(panel.locator('.check-fail .check-detail')).toContainText(
    'publication established',
  );
  await expect(panel).toContainText('Check authorized devices and rotation history');
});

/* ------------------------------------------------------------------ *
 * 8 December 2026 — KEYTRANS status note (README only)
 * ------------------------------------------------------------------ *
 * Expected strings come from Datatracker, observed 2026-12-08:
 * draft-ietf-keytrans-architecture rev 13, Active Internet-Draft, intended
 * level Informational, IESG approved 2026-12-04, IESG state "RFC Ed Queue",
 * RFC Editor "blocked: Author Input Required"; draft-ietf-keytrans-protocol
 * rev 06, Active.
 */
import { readFileSync as readKtFile } from 'node:fs';
import { createHash as ktHash } from 'node:crypto';
import { dirname as ktDirname, join as ktJoin } from 'node:path';
import { fileURLToPath as ktUrl } from 'node:url';

const KT_DIR = ktDirname(ktUrl(import.meta.url));
const KT_ARCH = 'https://datatracker.ietf.org/doc/draft-ietf-keytrans-architecture/';
const KT_LABEL = 'approved Internet-Draft (Informational)';
const ktNorm = (s: string) =>
  s.replace(/\s+/g, ' ').trim()
    .replace(/\b[0-9A-Fa-f]{8,}\b/g, '<hex>')
    .replace(/(?:\b[0-9A-F]{2}\b ){7}\b[0-9A-F]{2}\b/g, '<fingerprint>')
    .replace(/\b[0-9a-f]{6,}…/g, '<hex…>')
    .replace(/\b\d{8,}\b/g, '<num>')
    .replace(/\b6[34]-bit\b/g, '<6x>-bit');

test.describe('KEYTRANS status note (README, December 2026)', () => {
  const readme = () => readKtFile(ktJoin(KT_DIR, '..', 'README.md'), 'utf8');
  const bullet = () => readme().split('\n').find((l) => l.startsWith('- **IETF KEYTRANS**'))!;
  const note = () => readme().split('\n').find((l) => l.startsWith('**Standards reviewed 8 December 2026**'))!;

  test('(a) source ID and official Datatracker link', () => {
    expect(bullet()).toContain('draft-ietf-keytrans-architecture-13');
    expect(bullet()).toContain(`](${KT_ARCH})`);
    expect(note()).toContain('draft-ietf-keytrans-architecture-13');
    expect(readme()).not.toMatch(/opencryptology\.org|utm_/);
  });

  test('(b) date observed and classification label', () => {
    expect(bullet()).toContain(KT_LABEL);
    expect(note()).toContain(KT_LABEL);
    expect(bullet()).toContain('Datatracker state observed 8 December 2026');
    expect(bullet()).toContain('December 4, 2026');
    expect(bullet()).toContain('RFC Ed Queue');
  });

  test('(c) scope caveats: not a published RFC, architecture only, no wire-format conformance', () => {
    const b = bullet();
    expect(b).toContain('not a published RFC');
    expect(b).toContain('architecture only');
    expect(b).toContain('the wire protocol is a separate document');
    expect(b).not.toMatch(/\bRFC \d{4,5}\b/);
    expect(note()).toContain('does not claim conformance');
    // The pre-existing disclaimer is kept.
    expect(readme()).toContain('**Do NOT use it** as a key-transparency implementation, as a KEYTRANS wire-format reference');
  });

  test('(d) no break/insecure wording next to a standardized primitive', () => {
    const t = `${bullet()} ${note()}`;
    for (const m of t.matchAll(/\b(broken|break|breaks|insecure)\b/gi)) {
      expect(/(ML-KEM|ML-DSA|AES|X25519|Ed25519|P-256|SHA-256)/.test(t.slice(Math.max(0, m.index! - 80), m.index! + 80))).toBe(false);
    }
  });

  test('(e) lab outputs are unchanged', async ({ page }) => {
    const baseline = JSON.parse(readKtFile(ktJoin(KT_DIR, 'claims-baseline.json'), 'utf8'));
    await page.goto('./');
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(800);
    // The Challenge has its own spec. Leave out its callout, its strip entry and its panel.
    await page.evaluate(() => {
      document.querySelector('.exhibit-strip a[href="#challenge"]')?.closest('li')?.remove();
      for (const added of document.querySelectorAll('.challenge-callout, #challenge')) added.remove();
    });
    const visible = ktNorm(String(await page.evaluate(`document.body.innerText`)));
    const all = ktNorm(String(await page.evaluate(`document.body.textContent`)));
    expect(ktHash('sha256').update(visible).digest('hex')).toBe(baseline.sha256);
    expect(all.length).toBe(baseline.textContentLength);
  });
});
