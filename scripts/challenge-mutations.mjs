/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/which-layer-detects-it.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every answer that was worked out by hand, with real trees and signatures";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won in fresh games by checking the layers in order, and never when only the size of the log is checked",
    before: "prediction === answer,",
    after: "prediction !== answer," },
  // The lab's own outcome.
  { name: "Alice forgets what she saw", owner: byHand,
    before: "  const old = one.alice_saw_before;",
    after: "  const old = null as Case['alice_saw_before'];" },
  { name: "the directory signs for Mallory", owner: byHand,
    before: "one.signed_by === 'directory' ? directoryKey : randomBytes(32)",
    after: "directoryKey" },
  { name: "no gossip", owner: byHand,
    before: "compared.equivocationProven ? 'gossip' : 'none'",
    after: "'none'" },
];
