"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import hashlib
import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

CASES = json.loads((ROOT / "fixtures" / "scenarios.json").read_text(encoding="utf-8"))["cases"]


class KeyMirrorTests(FrameChecks, unittest.TestCase):
    EXERCISE = "which-layer-detects-it"
    SOLUTION = STARTER = "which_layer_detects_it.py"
    # This program believes that a log is consistent as long as it did not get shorter.
    CONTROL = ("log[:len(before)] != before:", "len(log) < len(before):")
    WRONG_ITEMS = (1, True, None, "Gossip", ["gossip"])

    def wrong(self, answer):
        return "gossip" if answer == "none" else "none"

    def test_scenarios_worked_out_by_hand_are_reproduced(self):
        for one in CASES:
            with self.subTest(one["why"]):
                self.assertEqual([outcome.answer for outcome in oracle.run_lab(one["info"])], one["first_alarm"])
                self.assertEqual([oracle.read_case(case) for case in one["info"]["cases"]], one["first_alarm"])
                game = oracle.create_game(self.EXERCISE, one["info"])
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), one["first_alarm"])

    def test_three_more_careless_programs_never_win(self):
        for change in (("if len(log) == len(carol) and log != carol:", "if log != carol:"),
                       ("if len(log) == len(carol) and log != carol:", "if True:"),
                       ("if before is not None and log[:len(before)] != before:", "if before is None or log[:len(before)] != before:")):
            careless = self.program(*change)
            wins = sum(run_game.play(careless, self.EXERCISE).won for _ in range(12))
            self.assertEqual(wins, 0, change)

    def test_every_scenario_makes_sense_and_no_list_of_answers_is_common(self):
        answers = Counter()
        for _ in range(600):
            cases = oracle.draw_scenario()["cases"]
            self.assertEqual([case["case"] for case in cases], oracle.CASES)
            for case in cases:
                self.assertIn(case["signed_by"], ("directory", "mallory"))
                self.assertTrue(case["answer"].startswith("bob:"))
                for log in (case["log_for_alice"], case["log_for_carol"], case["alice_saw_before"] or ["one"]):
                    self.assertTrue(1 <= len(log) <= 9)
                    self.assertEqual(len(log), len(set(log)))
            right = [oracle.read_case(case) for case in cases]
            self.assertEqual(set(right), set(oracle.LAYERS))
            self.assertGreaterEqual(right.count("none"), 2)
            for careless in oracle.CARELESS:
                self.assertNotEqual(right, [oracle.read_case(case, **careless) for case in cases])
            answers[tuple(right)] += 1
        # The most likely list has a chance of 1 in 4200.
        self.assertLess(max(answers.values()), 6)

    def test_the_paper_rule_agrees_with_the_proofs(self):
        for _ in range(25):
            cases = oracle.draw_scenario()["cases"]
            self.assertEqual([oracle.run_case(case).answer for case in cases], [oracle.read_case(case) for case in cases])

    def test_the_merkle_proofs_hold_for_true_claims_only(self):
        leaves = [bytes([number]) for number in range(9)]
        self.assertEqual(oracle.tree_root(leaves[:1]), hashlib.sha256(b"\x00\x00").digest())
        for size in range(1, 10):
            root = oracle.tree_root(leaves[:size])
            for index in range(size):
                proof = oracle.inclusion_proof(index, leaves[:size])
                self.assertTrue(oracle.included(leaves[index], index, size, proof, root))
                self.assertFalse(oracle.included(b"other", index, size, proof, root))
            for old in range(1, size + 1):
                proof, before = oracle.consistency_proof(old, leaves[:size]), oracle.tree_root(leaves[:old])
                self.assertTrue(oracle.consistent(old, before, size, root, proof))
                changed = oracle.tree_root([b"other", *leaves[1:old]])
                self.assertFalse(oracle.consistent(old, changed, size, root, proof))

    def test_a_signature_verifies_only_for_its_key_and_its_message(self):
        private, public = oracle.new_key()
        signature = oracle.sign(private, b"a message")
        self.assertTrue(oracle.verify(public, b"a message", signature))
        self.assertFalse(oracle.verify(public, b"another message", signature))
        self.assertFalse(oracle.verify(oracle.new_key()[1], b"a message", signature))


if __name__ == "__main__":
    unittest.main()
