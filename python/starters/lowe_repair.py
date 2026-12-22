def build_input(oracle) -> list[str]:
    game = oracle.info()
    for key, value in game.items():
        print(key, "=", value)

    b = game["responder"]
    nb = game["responder_nonce"]

    # Message 2 is {?na, nb}_pk?I: the responder b sends back the nonce ?na
    # that it received, and its own nonce nb, encrypted for the partner ?I that
    # the first message named. You return the fields between the braces.
    fields = list(game["message_2_fields"])   # ["?na", nb]

    # You may add up to 3 fields after these two. A field is ?na, ?I, b, nb,
    # "pk" + b, "pk?I", or a signature by b such as "[" + nb + "]_sk" + b.
    # TODO: add the field that makes the relayed message 2 fail.
    return fields
