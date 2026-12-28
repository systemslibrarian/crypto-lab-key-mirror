def predict(scenario) -> list[str]:
    info = scenario.info()

    answers = []
    for case in info["cases"]:
        print(case["case"], "answer:", case["answer"], "- signed by:", case["signed_by"], "- Bob's real key:", case["bobs_real_key"])
        print("   Alice saw before:", case["alice_saw_before"])
        print("   log for Alice:   ", case["log_for_alice"])
        print("   log for Carol:   ", case["log_for_carol"])
        # TODO: find the first layer that raises an alarm:
        # "signature", "inclusion", "consistency", "gossip" or "none".
        answers.append("none")

    # One answer for each case, in this order.
    # For now this says that nobody ever notices anything.
    return answers
