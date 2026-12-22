def build_input(oracle) -> list[str]:
    game = oracle.info()
    b = game["responder"]

    # In the relay, the initiator receives a message 2 that the responder b
    # wrote, while the initiator believes it is talking to the attacker.
    # Add the responder's own name. The initiator then checks that this field
    # names the partner it chose. The relayed message names b, not the
    # attacker, so the initiator refuses it and never reveals the nonce.
    return list(game["message_2_fields"]) + [b]
