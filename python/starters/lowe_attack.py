def enc(fields: list[str], agent: str) -> str:
    """The fields encrypted with the agent's public key: enc(["Na", "A"], "B") is "{Na, A}_pkB"."""
    return "{" + ", ".join(fields) + "}_pk" + agent


def deliver(agent: str, message: str) -> str:
    """One delivery: the attacker gives this message to this agent."""
    return agent + ": " + message


def build_input(oracle) -> list[str]:
    game = oracle.info()
    for key, value in game.items():
        print(key, "=", value)

    a = game["initiator"]          # starts a session with the attacker
    b = game["responder"]          # answers whoever starts a session with it
    m = game["attacker"]           # you: you carry every message and hold the private key "sk" + m
    na = game["initiator_nonce"]   # the nonce in the initiator's first message
    nb = game["responder_nonce"]   # the secret you want to learn

    # Return a list of deliveries, in order. deliver("T", enc(["x", "y"], "T"))
    # is "T: {x, y}_pkT": the attacker gives T the message {x, y}_pkT.
    # TODO: make the attacker learn nb while b believes it is talking to a.
    return []
