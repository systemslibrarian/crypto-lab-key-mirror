# Key Mirror Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-key-mirror/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/which_layer_detects_it.py` and read it. It prints the seven answers of the directory.
2. Run it. It says that nobody ever notices anything, so it wins no games yet.

   ```sh
   python3 run_game.py starters/which_layer_detects_it.py
   ```

3. Find the first layer that raises an alarm for each answer.

On Windows, type `py` instead of `python3`.

## The exercise

Alice asks a key directory for the key of Bob. The directory may lie and give her the key of Mallory. Alice
checks the answer in four layers, as on the page. Which layer raises the first alarm?

`scenario.info()` returns a dictionary with one entry, `cases`. It is a list of seven dictionaries:

| Name | Value |
| --- | --- |
| `case` | the name of the case, `L1` to `L7` |
| `bobs_real_key` | the key that Bob really has. Alice does not know it. |
| `answer` | the entry that Alice receives, for example `bob:K66` |
| `signed_by` | who signed this answer: `directory` or `mallory` |
| `alice_saw_before` | the log that Alice accepted at her last visit, or `None` on the first contact |
| `log_for_alice` | the log behind the signed tree head that Alice receives now |
| `log_for_carol` | the log behind the signed tree head that Carol receives now |

Each log is a list of entries, the oldest first. An entry is a user and a key, such as `bob:K20`. The
directory signs every tree head itself, and it always sends the best proofs that exist for its log.

The rules are the rules of the page:

- `signature`: the answer has to be signed with the key of the directory.
- `inclusion`: the answer has to be an entry of the log for Alice.
- `consistency`: the log for Alice has to begin with exactly the entries that she saw before, in the
  same order. On the first contact this check is skipped.
- `gossip`: Alice and Carol compare their signed tree heads. Two heads of the same size with different roots
  prove the lie. Heads of different sizes cannot be compared.
- `none`: no layer raises an alarm.

`predict(scenario)` must return a list of seven texts, in the same order as `cases`: `"signature"`,
`"inclusion"`, `"consistency"`, `"gossip"` or `"none"`. If more than one layer would raise an alarm, name
the first one in this order.

You win a game when all seven answers are right. Every word is the right answer at least once, and `none`
at least twice. Guessing wins at most 1 game in 4200. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The private keys stay in the other process, and the trees and proofs are made and checked only after your
answer is in. Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run, and the stopped game is not a win and not a loss.

## One difference from the page

The Merkle trees and the proofs are real and use SHA-256, as on the page. The page signs with Ed25519.
Python has no signatures of its own, so this kit has a small Schnorr signature in a 768-bit group. A signature
still verifies only under the key that made it, so the right answers are the same. The group is far too
small for real use.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the scenarios, the signatures, the Merkle trees and the four checks.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real messages. Real
messengers use a maintained and reviewed key transparency system.
