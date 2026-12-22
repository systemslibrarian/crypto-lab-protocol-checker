def enc(fields: list[str], agent: str) -> str:
    return "{" + ", ".join(fields) + "}_pk" + agent


def deliver(agent: str, message: str) -> str:
    return agent + ": " + message


def build_input(oracle) -> list[str]:
    game = oracle.info()
    a, b, m = game["initiator"], game["responder"], game["attacker"]
    na, nb = game["initiator_nonce"], game["responder_nonce"]

    # a opens a session with the attacker and sends {na, a}_pk m. The attacker
    # holds sk m, so it reads na. It encrypts the same two fields again, now for b.
    # The message still names a, so b believes that a started this session.
    to_b = deliver(b, enc([na, a], b))

    # b answers a with {na, nb}_pk a. The attacker cannot open it, but a can.
    # The attacker forwards it unchanged. a sees its own na and accepts it.
    # Then a answers its own partner, the attacker, with {nb}_pk m.
    # The attacker opens that message with sk m and learns nb.
    to_a = deliver(a, enc([na, nb], a))
    return [to_b, to_a]
