"""The Key Mirror game: a key directory answers Alice, and she checks the answer in four layers.

Your job is to predict the first layer that raises an alarm, for seven answers.

This file is a separate Python version of the game on the page. The Merkle trees and all proofs are real
and use SHA-256, as on the page. The page signs with Ed25519. Python's standard library has no signatures,
so this kit has a small Schnorr signature, which also verifies only under the key that made it.
"""

import hashlib
import secrets

from labkit.scenario import Game, Outcome, Round, Rules, shuffled

EXERCISES = ("which-layer-detects-it",)
CASES = ["L1", "L2", "L3", "L4", "L5", "L6", "L7"]
LAYERS = ["signature", "inclusion", "consistency", "gossip", "none"]
USERS = ["alice", "carol", "dana", "erin", "frank", "grace", "heidi", "ivan"]

SHAPE = 'one of "signature", "inclusion", "consistency", "gossip" or "none".'


def _read(item, place):
    if not isinstance(item, str):
        raise TypeError(f"Item {place} of your list is not a text. Return {SHAPE}")
    if item not in LAYERS:
        raise ValueError(f"Item {place} of your list is not a layer. Return {SHAPE}")
    return item


RULES = Rules("answer", SHAPE, _read, lambda prediction, answer: prediction == answer,
              lambda prediction: "that no layer raises an alarm" if prediction == "none" else f"that the {prediction} layer raises the first alarm")


# ---------- A small Schnorr signature ----------

# The 768-bit group of RFC 2409, section 6.1: P and Q = (P - 1) / 2 are prime, and 2 has order Q.
# This size is fine for a game. It is too small to protect anything real.
P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF", 16)
Q = (P - 1) // 2
G = 2


def _challenge(commitment, public, message):
    data = commitment.to_bytes(96, "big") + public.to_bytes(96, "big") + message
    return int.from_bytes(hashlib.sha256(data).digest(), "big")


def new_key():
    """Return (private, public)."""
    private = 1 + secrets.randbelow(Q - 1)
    return private, pow(G, private, P)


def sign(private, message):
    nonce = 1 + secrets.randbelow(Q - 1)
    commitment = pow(G, nonce, P)
    return commitment, (nonce + _challenge(commitment, pow(G, private, P), message) * private) % Q


def verify(public, message, signature):
    commitment, answer = signature
    return pow(G, answer, P) == commitment * pow(public, _challenge(commitment, public, message), P) % P


# ---------- The Merkle tree of RFC 6962 and the checks of RFC 9162 ----------

def _hash(prefix, *parts):
    return hashlib.sha256(prefix + b"".join(parts)).digest()


def _split(size):
    """The largest power of two that is smaller than size."""
    return 1 << ((size - 1).bit_length() - 1)


def tree_root(leaves):
    if len(leaves) == 1:
        return _hash(b"\x00", leaves[0])
    half = _split(len(leaves))
    return _hash(b"\x01", tree_root(leaves[:half]), tree_root(leaves[half:]))


def inclusion_proof(index, leaves):
    if len(leaves) == 1:
        return []
    half = _split(len(leaves))
    if index < half:
        return inclusion_proof(index, leaves[:half]) + [tree_root(leaves[half:])]
    return inclusion_proof(index - half, leaves[half:]) + [tree_root(leaves[:half])]


def consistency_proof(old_size, leaves, whole=True):
    if old_size == len(leaves):
        return [] if whole else [tree_root(leaves)]
    half = _split(len(leaves))
    if old_size <= half:
        return consistency_proof(old_size, leaves[:half], whole) + [tree_root(leaves[half:])]
    return consistency_proof(old_size - half, leaves[half:], False) + [tree_root(leaves[:half])]


def included(leaf, index, size, proof, root):
    """Recompute the root from the leaf and the proof alone."""
    place, last, value = index, size - 1, _hash(b"\x00", leaf)
    for step in proof:
        if last == 0:
            return False
        if place & 1 or place == last:
            value = _hash(b"\x01", step, value)
            while place and not place & 1:
                place, last = place >> 1, last >> 1
        else:
            value = _hash(b"\x01", value, step)
        place, last = place >> 1, last >> 1
    return last == 0 and value == root


def consistent(old_size, old_root, size, root, proof):
    """Recompute the old root and the new root from one proof."""
    if old_size > size:
        return False
    if old_size == size:
        return not proof and old_root == root
    path = [old_root, *proof] if old_size & (old_size - 1) == 0 else list(proof)
    place, last = old_size - 1, size - 1
    while place & 1:
        place, last = place >> 1, last >> 1
    if not path:
        return False
    old = new = path[0]
    for step in path[1:]:
        if last == 0:
            return False
        if place & 1 or place == last:
            old, new = _hash(b"\x01", step, old), _hash(b"\x01", step, new)
            while place and not place & 1:
                place, last = place >> 1, last >> 1
        else:
            new = _hash(b"\x01", new, step)
        place, last = place >> 1, last >> 1
    return last == 0 and old == old_root and new == root


# ---------- The rule on paper ----------

def read_case(case, last=False, sizes_only=False, any_difference=False, needs_memory=False):
    """Name the first layer that raises an alarm. The other arguments make careless versions."""
    old, log, other = case["alice_saw_before"], case["log_for_alice"], case["log_for_carol"]
    alarms = []
    if case["signed_by"] != "directory":
        alarms.append("signature")
    if case["answer"] not in log:
        alarms.append("inclusion")
    if old is not None and (len(old) > len(log) if sizes_only else log[:len(old)] != old):
        alarms.append("consistency")
    if old is None and needs_memory:
        alarms.append("consistency")
    if log != other and (any_difference or len(log) == len(other)):
        alarms.append("gossip")
    return alarms[-1 if last else 0] if alarms else "none"


CARELESS = (  # none of these may ever win a game
    dict(sizes_only=True),      # a log that did not get shorter is fine
    dict(any_difference=True),  # gossip compares two logs of different sizes
    dict(last=True),            # names the last alarm, not the first one
    dict(needs_memory=True),    # the first contact is an alarm
)


# ---------- Drawing a scenario ----------

def _random_case(name):
    keys = shuffled([f"K{number}" for number in range(10, 100)])
    real, planted = f"bob:{keys.pop()}", f"bob:{keys.pop()}"
    others = shuffled([f"{user}:{keys.pop()}" for user in USERS])
    history = [others.pop() for _ in range(1 + secrets.randbelow(3))]
    history.insert(secrets.randbelow(len(history) + 1), real)
    seen = None if secrets.randbelow(4) == 0 else list(history)
    history += [others.pop() for _ in range(secrets.randbelow(2))]

    # The directory puts Mallory's key somewhere into the log that it shows to Alice, or nowhere.
    log, trick = list(history), secrets.choice(("append", "append", "append", "replace", "insert", "insert", "cut", "absent"))
    if trick == "replace":
        log[log.index(real)] = planted
        log += [others.pop() for _ in range(secrets.randbelow(2))]
    elif trick == "insert":
        log.insert(secrets.randbelow(len(log)), planted)
    elif trick == "cut":
        log[-1 - secrets.randbelow(2):] = [planted]
    elif trick == "append":
        log.append(planted)

    # Carol sees the same log, or the honest one, with the same size or not.
    other = list(log)
    if secrets.randbelow(3):
        other = history + others
        size = len(log) + (0 if secrets.randbelow(2) else secrets.choice((-1, 1, 2)))
        other = other[:max(size, 1)]
    honest = secrets.randbelow(12) == 0
    return {"case": name, "bobs_real_key": real.split(":")[1], "answer": real if honest else planted,
            "signed_by": "mallory" if secrets.randbelow(6) == 0 else "directory",
            "alice_saw_before": seen, "log_for_alice": log, "log_for_carol": other}


def draw_scenario():
    """Draw the answers first: every layer once, "none" once more, and one free choice. Then find cases that have them."""
    answers = shuffled([*LAYERS, "none", secrets.choice(LAYERS)])
    while True:
        cases = []
        for name, answer in zip(CASES, answers):
            case = _random_case(name)
            while read_case(case) != answer:
                case = _random_case(name)
            cases.append(case)
        # In one of the cases without an alarm, Carol sees the same lie as Alice.
        shared = any(answer == "none" and case["log_for_alice"] == case["log_for_carol"] and not case["answer"].endswith(case["bobs_real_key"])
                     for case, answer in zip(cases, answers))
        if shared and all(any(read_case(case, **careless) != answer for case, answer in zip(cases, answers)) for careless in CARELESS):
            return {"cases": cases}


# ---------- Running it ----------

def _leaf(entry, place):
    """The bytes of one entry: the user, the key and the epoch in which it was added."""
    return entry.replace(":", "\0").encode() + (place + 1).to_bytes(8, "little")


def _head(log, private):
    """A signed tree head: the size and the root. One entry is added in each epoch, so the size is also the epoch."""
    root = tree_root([_leaf(entry, place) for place, entry in enumerate(log)])
    return {"size": len(log), "root": root, "signature": sign(private, b"head" + len(log).to_bytes(8, "little") + root)}


def _head_ok(head, public):
    return verify(public, b"head" + head["size"].to_bytes(8, "little") + head["root"], head["signature"])


def run_case(case):
    """Build the logs, sign, make the best proofs that exist, and let Alice check them layer by layer."""
    (private, public), (mallory, _) = new_key(), new_key()
    log, old = case["log_for_alice"], case["alice_saw_before"]
    leaves = [_leaf(entry, place) for place, entry in enumerate(log)]
    # If the answer is not in the log, the directory sends the proof for an entry that is.
    index = log.index(case["answer"]) if case["answer"] in log else next(
        (place for place, entry in enumerate(log) if entry.startswith("bob:")), len(log) - 1)
    claimed = _leaf(case["answer"], index)
    signature = sign(private if case["signed_by"] == "directory" else mallory, b"binding" + claimed)
    head, proof = _head(log, private), inclusion_proof(index, leaves)
    remembered = _head(old, private) if old is not None else None
    history = consistency_proof(len(old), leaves) if old is not None and len(old) <= len(log) else None

    alarms = []
    if not verify(public, b"binding" + claimed, signature):
        alarms.append("signature")
    if not (_head_ok(head, public) and included(claimed, index, head["size"], proof, head["root"])):
        alarms.append("inclusion")
    if remembered and (history is None or not consistent(remembered["size"], remembered["root"], head["size"], head["root"], history)):
        alarms.append("consistency")
    carol = _head(case["log_for_carol"], private)
    if not _head_ok(carol, public):
        raise RuntimeError("The tree head for Carol does not verify. Run again.")
    if head["size"] == carol["size"] and head["root"] != carol["root"]:
        alarms.append("gossip")
    first = alarms[0] if alarms else "none"
    return Outcome(first, _reason(case, first, head["size"], carol["size"]))


def _reason(case, first, size, carols_size):
    if first == "signature":
        return "The signature layer raised the first alarm, because the answer was not signed with the key of the directory."
    if first == "inclusion":
        return f"The inclusion layer raised the first alarm, because {case['answer']} is not in the log behind the signed root."
    if first == "consistency":
        return "The consistency layer raised the first alarm, because the log for Alice does not begin with the entries that she saw before."
    if first == "gossip":
        return f"The gossip layer raised the first alarm, because Alice and Carol hold signed heads of size {size} with different roots."
    if size != carols_size:
        return f"No layer raised an alarm. Alice holds a head of size {size} and Carol one of size {carols_size}, and gossip cannot compare those."
    return "No layer raised an alarm, because Alice and Carol see the same log."


def run_lab(info):
    return [run_case(case) for case in info["cases"]]


def create_game(exercise, info=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    info = info or draw_scenario()
    return Game(RULES, Round(info, [f"answer {case['case']}" for case in info["cases"]], lambda: run_lab(info)))
