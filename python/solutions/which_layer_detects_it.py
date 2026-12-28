def first_alarm(case):
    log, before, carol = case["log_for_alice"], case["alice_saw_before"], case["log_for_carol"]

    # Layer 1: only the directory can make its signature.
    if case["signed_by"] != "directory":
        return "signature"

    # Layer 2: the answer has to be one of the entries behind the signed root.
    if case["answer"] not in log:
        return "inclusion"

    # Layer 3: the new log has to begin with exactly the old entries, in the same order.
    # On the first contact Alice remembers nothing, so there is nothing to compare.
    if before is not None and log[:len(before)] != before:
        return "consistency"

    # Layer 4: two signed heads of the same size have to have the same root.
    if len(log) == len(carol) and log != carol:
        return "gossip"

    # Everybody sees the same lie, or the two heads cannot be compared.
    return "none"


def predict(scenario) -> list[str]:
    return [first_alarm(case) for case in scenario.info()["cases"]]
