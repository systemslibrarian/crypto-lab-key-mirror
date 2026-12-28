import starter from '../python/starters/which_layer_detects_it.py?raw';
import solution from '../python/solutions/which_layer_detects_it.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createWhichLayerDetectsItGame } from './challenge/which-layer-detects-it';

export function mountKeyMirrorChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: 'key-mirror',
    level: 'Intermediate',
    goal: 'Predict which layer of checks notices first that a key directory is lying to Alice.',
    intro:
      'In exhibits 1 and 2 the directory tells one lie, and only gossip finds it. Now you get seven answers with different lies, and one of them may even be honest. You see the logs behind each answer and write the rule that names the first alarm. Then the lab builds real trees, signs the heads, makes the proofs, and lets Alice check everything.',
    rules:
      'Every game has 7 new answers. Each of the five words is right at least once, and "none" at least twice. Guessing wins at most 1 game in 4200. You win a game when all 7 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'which-layer-detects-it',
      label: 'Find the first alarm',
      description:
        'Alice asks the directory for the key of Bob. The directory may give her the key of Mallory. You see the answer, who signed it, the log that Alice saw before, the log that she gets now and the log that Carol gets now. Your program must name for each answer the first layer that raises an alarm, or say that no layer does.',
      inputHint:
        'Return a list of 7 texts, in the order of the cases: "signature", "inclusion", "consistency", "gossip" or "none".',
      apiHint:
        'def predict(scenario) -> list[str]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "cases", a list of 7 dictionaries. Each has "case", its name, "bobs_real_key", "answer", the entry that Alice receives, "signed_by", which is "directory" or "mallory", "alice_saw_before", the log of her last visit or None, "log_for_alice" and "log_for_carol". A log is a list of entries, the oldest first. An entry is a text such as "bob:K20".',
      explanation:
        'The success rate is the percentage of fresh scenarios for which all your predictions were right. The result is about the checks of this lab. It does not say how often people really compare their tree heads, and it does not test SHA-256 or Ed25519.',
      card: {
        construction:
          'The checks are the four layers of exhibit 2, in the same order. Signature: the directory signed the answer. Inclusion: the answer is an entry of the log behind the signed root. Consistency: the new log begins with everything that Alice saw before. Gossip: Alice and Carol compare their signed tree heads. The directory signs all its tree heads correctly and sends the best proofs that exist for its log.',
        game: 'Alice does not know the real key of Bob. On the first contact she has no old tree head, and the consistency check is skipped. Gossip can prove a lie only when both heads have the same size.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Suppose that the directory adds the key of Mallory at the end of its log and shows this log to everybody. Before you run anything, decide which of the four layers notices it.',
        notes: [
          'If more than one layer would raise an alarm, name the first one in the order of the page.',
          '"none" does not mean that the answer is honest. Compare it with the real key of Bob.',
          'A log that got shorter is not a continuation of the old one.',
        ],
        links: [
          { href: 'https://doi.org/10.17487/RFC6962', label: 'RFC 6962: Merkle inclusion and consistency proofs' },
          { href: 'https://doi.org/10.1109/cns.2015.7346853', label: 'Efficient gossip protocols for verifying the consistency of certificate logs' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Ask the four questions in order.',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program asks one question for each layer and stops at the first alarm. The signature stops an outsider, but the directory can sign its own lie. Inclusion stops an answer that is not in the log, but the directory can put it there. Consistency stops a directory that changes or removes what Alice already saw, but it can add the lie at the end, and a new user has nothing to compare. Gossip stops a directory that shows two different logs of the same size. If everybody sees the same lie, all four layers are satisfied. Then only Bob can notice it, when he looks for keys under his own name, as in exhibit 5.',
      createGame: () => createWhichLayerDetectsItGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 7 texts, for example <code>return ["none", "gossip", "signature", "none", "consistency", "inclusion", "none"]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. For one game, compare the three logs of each case on paper and mark the first difference.',
        'Write down your seven answers before you change the program.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the consistency check so that it only asks whether the log got shorter. Find a case that it gets wrong and say what the directory changed.',
        'Take a case with the answer "none" in which Bob’s key is false. Say who could still notice the lie, and what this person has to do.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  });
}
