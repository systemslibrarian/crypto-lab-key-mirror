/**
 * Challenge game: name the first layer that raises an alarm.
 *
 * A key directory answers Alice seven times. Each time the program sees the logs that the directory
 * shows to Alice and to Carol, what Alice saw before, and who signed the answer. It names the first
 * layer that notices something. Then the lab builds the logs with its own Merkle trees and
 * signatures, and lets its own client check every answer.
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { bytesToHex, randomBytes } from '../core/bytes';
import { DirectoryClient, gossip } from '../directory/client';
import { bindingLeaf, bindingMessage, sthMessage } from '../directory/server';
import type { Binding, LookupResponse, SignedTreeHead } from '../directory/types';
import { MerkleLog } from '../merkle/tree';
import { createScenarioGame, pick, randomBelow, shuffled, type Outcome, type ScenarioRules } from './scenario-game';

/** In the order in which the layers are checked. */
export const LAYERS = ['signature', 'inclusion', 'consistency', 'gossip', 'none'] as const;
export type Layer = (typeof LAYERS)[number];

/** One entry of a log, written as "user:key". */
export type Entry = `${string}:${string}`;

export interface Case {
  readonly case: string;
  readonly bobs_real_key: string;
  readonly answer: Entry;
  readonly signed_by: 'directory' | 'mallory';
  readonly alice_saw_before: readonly Entry[] | null;
  readonly log_for_alice: readonly Entry[];
  readonly log_for_carol: readonly Entry[];
}

const SHAPE = 'one of "signature", "inclusion", "consistency", "gossip" or "none".';

export const rules: ScenarioRules<Layer> = {
  exercise: 'which-layer-detects-it',
  noun: 'answer',
  shape: SHAPE,
  read(item, place) {
    const found = LAYERS.find((layer) => layer === item);
    if (!found) throw new Error(`Item ${place} of your list is not a layer. Return ${SHAPE}`);
    return found;
  },
  agrees: (prediction, answer) => prediction === answer,
  say: (prediction) => (prediction === 'none' ? 'that no layer raises an alarm' : `that the ${prediction} layer raises the first alarm`),
  toWire: (value) => value,
};

/* ---------- On paper ---------- */

export const CARELESS = [
  'notShorterIsConsistent', // a log that did not get shorter is fine
  'gossipComparesAllSizes', // two heads of different sizes can be compared
  'namesTheLastAlarm',
  'firstContactIsAnAlarm',
] as const;
export type CarelessRule = (typeof CARELESS)[number];

const beginsWith = (log: readonly Entry[], old: readonly Entry[]): boolean => old.every((entry, place) => entry === log[place]);
const equal = (a: readonly Entry[], b: readonly Entry[]): boolean => a.length === b.length && beginsWith(a, b);

/** Name the first layer that raises an alarm. With `rule`, make one careless mistake. */
export function readCase(one: Case, rule?: CarelessRule): Layer {
  const { answer, signed_by, alice_saw_before: old, log_for_alice: log, log_for_carol: other } = one;
  const alarms: Layer[] = [];
  if (signed_by !== 'directory') alarms.push('signature');
  if (!log.includes(answer)) alarms.push('inclusion');
  if (old === null ? rule === 'firstContactIsAnAlarm' : rule === 'notShorterIsConsistent' ? old.length > log.length : !beginsWith(log, old)) alarms.push('consistency');
  if (!equal(log, other) && (rule === 'gossipComparesAllSizes' || log.length === other.length)) alarms.push('gossip');
  return alarms[rule === 'namesTheLastAlarm' ? alarms.length - 1 : 0] ?? 'none';
}

/* ---------- Drawing ---------- */

export const CASES = ['L1', 'L2', 'L3', 'L4', 'L5', 'L6', 'L7'] as const;
const USERS = ['alice', 'carol', 'dana', 'erin', 'frank', 'grace', 'heidi', 'ivan'] as const;
const TRICKS = ['append', 'append', 'append', 'replace', 'insert', 'insert', 'cut', 'absent'] as const;

function randomCase(name: string): Case {
  const keys = shuffled(Array.from({ length: 90 }, (_, number) => `K${number + 10}`));
  const [realKey, plantedKey] = [keys.pop()!, keys.pop()!];
  const [real, planted]: Entry[] = [`bob:${realKey}`, `bob:${plantedKey}`];
  const others = shuffled(USERS.map((user): Entry => `${user}:${keys.pop()!}`));
  const some = (count: number): Entry[] => others.splice(0, count);

  const history = some(1 + randomBelow(3));
  history.splice(randomBelow(history.length + 1), 0, real!);
  const seen = randomBelow(4) === 0 ? null : [...history];
  history.push(...some(randomBelow(2)));

  // The directory puts Mallory's key somewhere into the log that it shows to Alice, or nowhere.
  const log = [...history];
  const trick = pick(TRICKS);
  if (trick === 'append') log.push(planted!);
  if (trick === 'insert') log.splice(randomBelow(log.length), 0, planted!);
  if (trick === 'cut') log.splice(log.length - 1 - randomBelow(2), 2, planted!);
  if (trick === 'replace') {
    log[log.indexOf(real!)] = planted!;
    log.push(...some(randomBelow(2)));
  }

  // Carol sees the same log, or the honest one, with the same size or not.
  let other = [...log];
  if (randomBelow(3) > 0) {
    const size = log.length + (randomBelow(2) === 1 ? 0 : pick([-1, 1, 2]));
    other = [...history, ...others].slice(0, Math.max(size, 1));
  }
  return {
    case: name,
    bobs_real_key: realKey,
    answer: randomBelow(12) === 0 ? real! : planted!,
    signed_by: randomBelow(6) === 0 ? 'mallory' : 'directory',
    alice_saw_before: seen,
    log_for_alice: log,
    log_for_carol: other,
  };
}

function caseWith(name: string, answer: Layer): Case {
  let one = randomCase(name);
  while (readCase(one) !== answer) one = randomCase(name);
  return one;
}

/** Nothing raises an alarm, because Carol sees the same lie as Alice. */
export const isSharedLie = (one: Case): boolean =>
  readCase(one) === 'none' && equal(one.log_for_alice, one.log_for_carol) && one.answer !== `bob:${one.bobs_real_key}`;

/** Draw the answers first: every layer once, "none" once more, and one free choice. Then find cases that have them. */
export function drawCases(): Case[] {
  const answers = shuffled([...LAYERS, 'none', pick(LAYERS)] as Layer[]);
  for (;;) {
    const cases = CASES.map((name, place) => caseWith(name, answers[place]!));
    if (cases.some(isSharedLie) && CARELESS.every((rule) => cases.some((one, place) => readCase(one, rule) !== answers[place]))) return cases;
  }
}

/* ---------- Running it ---------- */

interface SignedLog {
  readonly log: MerkleLog;
  readonly bindings: readonly Binding[];
  readonly head: SignedTreeHead;
}

/** Which layer each check of the client belongs to. */
const LAYER_OF: Readonly<Record<string, Layer>> = {
  'ed25519 signature over binding': 'signature',
  'Merkle inclusion proof': 'inclusion',
  'Merkle consistency proof': 'consistency',
};

/** Build the logs, sign everything, make the best proofs that exist, and let the lab's client check them. */
export async function runCase(one: Case): Promise<Outcome<Layer>> {
  const directoryKey = randomBytes(32);
  const directoryPk = ed25519.getPublicKey(directoryKey);
  const names = new Map<string, string>(); // a real random key for each key name
  const bindingFor = (entry: Entry, epoch: number): Binding => {
    const [user, key] = entry.split(':') as [string, string];
    if (!names.has(key)) names.set(key, bytesToHex(randomBytes(32)));
    return { user, keyHex: names.get(key)!, epoch };
  };
  // One entry is added in each epoch, so the size of a log is also its epoch.
  const build = async (entries: readonly Entry[]): Promise<SignedLog> => {
    const log = new MerkleLog();
    const bindings = entries.map((entry, place) => bindingFor(entry, place + 1));
    for (const binding of bindings) await log.append(bindingLeaf(binding));
    const [size, root] = [log.size, await log.root()];
    return { log, bindings, head: { epoch: size, size, root, signature: ed25519.sign(sthMessage(size, size, root), directoryKey) } };
  };
  const respond = async ({ log, bindings, head }: SignedLog, index: number, claimed: Binding, signer: Uint8Array, from: number | null): Promise<LookupResponse> => ({
    binding: claimed,
    bindingSignature: ed25519.sign(bindingMessage(claimed), signer),
    sth: head,
    leafIndex: index,
    leaf: bindingLeaf(bindings[index]!),
    inclusionProof: await log.proveInclusion(index),
    consistency: from !== null && from <= log.size ? { fromSize: from, proof: await log.proveConsistency(from) } : null,
  });

  const alice = new DirectoryClient('Alice', directoryPk);
  const old = one.alice_saw_before;
  if (old) {
    const before = await build(old);
    const checks = await alice.verify(await respond(before, 0, before.bindings[0]!, directoryKey, null), 3);
    if (!checks.every((check) => check.ok)) throw new Error('The earlier answer to Alice did not verify. Run again.');
  }

  const now = await build(one.log_for_alice);
  // If the answer is not in the log, the directory sends the proof for an entry that is.
  let index = one.log_for_alice.indexOf(one.answer);
  if (index < 0) index = one.log_for_alice.findIndex((entry) => entry.startsWith('bob:'));
  if (index < 0) index = one.log_for_alice.length - 1;
  const signer = one.signed_by === 'directory' ? directoryKey : randomBytes(32);
  const response = await respond(now, index, bindingFor(one.answer, index + 1), signer, old && old.length);
  const failed = (await alice.verify(response, 3)).filter((check) => !check.ok).map((check) => check.label);
  const carol = await build(one.log_for_carol);
  const compared = gossip(now.head, carol.head, directoryPk);
  if (!compared.bothSigned || failed.some((label) => !(label in LAYER_OF))) throw new Error('A tree head of the lab did not verify. Run again.');

  const first: Layer = failed.length > 0 ? LAYER_OF[failed[0]!]! : compared.equivocationProven ? 'gossip' : 'none';
  return {
    answer: first,
    why: reason(one, first),
    evidence: { failed_checks: failed, alice_size: now.head.size, carol_size: carol.head.size, gossip_outcome: compared.outcome },
  };
}

function reason({ answer, log_for_alice: { length: size }, log_for_carol: { length: carols } }: Case, first: Layer): string {
  switch (first) {
    case 'signature':
      return 'The signature layer raised the first alarm, because the answer was not signed with the key of the directory.';
    case 'inclusion':
      return `The inclusion layer raised the first alarm, because ${answer} is not in the log behind the signed root.`;
    case 'consistency':
      return 'The consistency layer raised the first alarm, because the log for Alice does not begin with the entries that she saw before.';
    case 'gossip':
      return `The gossip layer raised the first alarm, because Alice and Carol hold signed heads of size ${size} with different roots.`;
    default:
      return size === carols
        ? 'No layer raised an alarm, because Alice and Carol see the same log.'
        : `No layer raised an alarm. Alice holds a head of size ${size} and Carol one of size ${carols}, and gossip cannot compare those.`;
  }
}

/** One fresh game for the browser Challenge. */
export function createWhichLayerDetectsItGame(cases: readonly Case[] = drawCases()): StudentGame<Layer[]> {
  return createScenarioGame(rules, {
    info: {
      cases: cases.map((one) => ({
        ...one,
        alice_saw_before: one.alice_saw_before && [...one.alice_saw_before],
        log_for_alice: [...one.log_for_alice],
        log_for_carol: [...one.log_for_carol],
      })),
    },
    names: cases.map((one) => `answer ${one.case}`),
    run: () => Promise.all(cases.map(runCase)),
  });
}
