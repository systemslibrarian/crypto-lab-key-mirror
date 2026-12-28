import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/scenarios.json';
import { CARELESS, createWhichLayerDetectsItGame, drawCases, isSharedLie, readCase, runCase, type Case, type Layer } from './which-layer-detects-it';

/** Answers worked out by hand. The Python kit reproduces the same file. */
const byHand = fixture.cases.flatMap(({ why, info, first_alarm }) =>
  (info.cases as unknown as Case[]).map((one, place) => ({ why, one, layer: first_alarm[place] as Layer })));

/** A student's program, written again here from the rules of the game: go through the layers in order. */
const judge = (cases: readonly Case[], notShorterIsConsistent = false): Layer[] =>
  cases.map((one) => {
    const [log, other, old] = [one.log_for_alice, one.log_for_carol, one.alice_saw_before ?? []];
    if (one.signed_by === 'mallory') return 'signature';
    if (!log.some((entry) => entry === one.answer)) return 'inclusion';
    const start = log.slice(0, old.length).join();
    if (notShorterIsConsistent ? log.length < old.length : start !== old.join()) return 'consistency';
    return log.length === other.length && log.join() !== other.join() ? 'gossip' : 'none';
  });

describe('Which layer detects it Challenge', () => {
  it('reproduces every answer that was worked out by hand, with real trees and signatures', async () => {
    expect(byHand).toHaveLength(21);
    for (const { why, one, layer } of byHand) {
      expect((await runCase(one)).answer, `${one.case}: ${why}`).toBe(layer);
      expect(readCase(one), `${one.case}: ${why}`).toBe(layer);
    }
    expect(judge(byHand.map(({ one }) => one))).toEqual(byHand.map(({ layer }) => layer));
  }, 30_000);

  it('gives the program the seven answers and the logs, and nothing about the outcome', async () => {
    const cases = drawCases();
    expect(await createWhichLayerDetectsItGame(cases).oracles.info!(null)).toEqual({ cases });
  });

  it('is won in fresh games by checking the layers in order, and never when only the size of the log is checked', async () => {
    for (let trial = 0; trial < 8; trial += 1) {
      const cases = drawCases();
      const game = createWhichLayerDetectsItGame(cases);
      expect(await game.finish(game.parseResult(judge(cases)))).toMatchObject({ won: true, title: 'All 7 predictions are right' });
      const careless = createWhichLayerDetectsItGame(cases);
      const lost = await careless.finish(careless.parseResult(judge(cases, true)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted that .* The consistency layer raised the first alarm, because /);
    }
  }, 60_000);

  it('uses every layer in every game, and all four careless rules fail every time', () => {
    const lists = new Set<string>();
    for (let draw = 0; draw < 1000; draw += 1) {
      const cases = drawCases();
      const right = cases.map((one) => readCase(one));
      expect(judge(cases)).toEqual(right);
      expect(cases).toHaveLength(7);
      expect(new Set(right).size).toBe(5);
      expect(right.filter((layer) => layer === 'none').length).toBeGreaterThanOrEqual(2);
      expect(cases.some(isSharedLie)).toBe(true);
      for (const { log_for_alice, log_for_carol } of cases) {
        expect(new Set(log_for_alice).size).toBe(log_for_alice.length);
        expect(new Set(log_for_carol).size).toBe(log_for_carol.length);
      }
      expect(CARELESS).toHaveLength(4);
      for (const rule of CARELESS) expect(cases.map((one) => readCase(one, rule)), rule).not.toEqual(right);
      lists.add(right.join());
    }
    expect(lists.size).toBeGreaterThan(700);
  });

  it('says which layer noticed the lie, or why nobody could', async () => {
    const whys = await Promise.all([4, 5, 6, 0, 2, 14].map(async (place) => (await runCase(byHand[place]!.one)).why));
    expect(whys).toEqual([
      'The signature layer raised the first alarm, because the answer was not signed with the key of the directory.',
      'The inclusion layer raised the first alarm, because bob:K66 is not in the log behind the signed root.',
      'The consistency layer raised the first alarm, because the log for Alice does not begin with the entries that she saw before.',
      'The gossip layer raised the first alarm, because Alice and Carol hold signed heads of size 4 with different roots.',
      'No layer raised an alarm, because Alice and Carol see the same log.',
      'No layer raised an alarm. Alice holds a head of size 4 and Carol one of size 5, and gossip cannot compare those.',
    ]);
  });
});
