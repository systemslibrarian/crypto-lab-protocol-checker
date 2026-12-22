"""The Protocol Checker game: the Needham-Schroeder public-key protocol in the Dolev-Yao model.

Three agents run the protocol. The initiator starts a session with the attacker, who is a
legitimate agent with its own key pair. The responder answers whoever starts a session with it.
The attacker carries every message. It can split pairs, open messages encrypted for its own
key, build pairs and encryptions from what it knows, and forward whole messages it has seen.
It cannot break encryption.

Exercise "lowe-attack": list the messages that the attacker delivers, so that it learns the
responder's nonce while the responder believes it is talking to an honest agent.
Exercise "lowe-repair": add fields to message 2, then a breadth-first search over every
interleaving of this scenario looks for an attack.

Every game gives the agents and nonces new names. This file is a separate Python version of the
lab's rules and search. It uses only the Python standard library.
"""

import random
import secrets
from collections import Counter, deque, namedtuple

EXERCISES = ("lowe-attack", "lowe-repair")
INFO_LIMIT = 8
# One capital letter per agent. G, I, K, N and O look like other symbols. A, B and M have fixed roles
# in the checker on the page, so a game never uses them.
NAME_POOL = "CDEFHJLPQRSTUVWXYZ"
MAX_DELIVERIES = 8
MAX_DELIVERY_TEXT = 300
MIN_FIELDS = 2
MAX_FIELDS = 5
MAX_FIELD_TEXT = 60
MAX_DEPTH = 6
STATE_CAP = 60_000

Names = namedtuple("Names", "initiator responder attacker initiator_nonce responder_nonce")
Result = namedtuple("Result", "won title detail")

# The atoms the rules below are written with. A game renames them.
LAB = Names("A", "B", "M", "Na", "Nb")

# ---- terms ---------------------------------------------------------------------------------------
# A term is a tuple: ("name", "A"), ("nonce", "Na"), ("var", "na", None), ("var", "I", "name"),
# ("pub", t), ("priv", t), ("pair", left, right), ("enc", body, key), ("sig", body, signer).


def name(x):
    return ("name", x)


def nonce(x):
    return ("nonce", x)


def var(x, sort=None):
    return ("var", x, sort)


def pub(t):
    return ("pub", t)


def priv(t):
    return ("priv", t)


def pair(left, right):
    return ("pair", left, right)


def enc(body, key):
    return ("enc", body, key)


def sig(body, signer):
    return ("sig", body, signer)


def tup(*items):
    """<a, <b, c>>: a list of two or more terms nests to the right."""
    term = items[-1]
    for item in reversed(items[:-1]):
        term = pair(item, term)
    return term


def show(term):
    """The page's notation: {Na, A}_pkB, [Nb]_skB, ?na."""
    kind = term[0]
    if kind in ("name", "nonce"):
        return term[1]
    if kind == "var":
        return "?" + term[1]
    if kind in ("pub", "priv"):
        return ("pk" if kind == "pub" else "sk") + show(term[1])
    if kind == "pair":
        return show(term[1]) + ", " + show(term[2])
    if kind == "enc":
        return "{" + show(term[1]) + "}_" + show(term[2])
    return "[" + show(term[1]) + "]_sk" + show(term[2])


def is_ground(term):
    if term[0] == "var":
        return False
    if term[0] in ("name", "nonce"):
        return True
    return all(is_ground(part) for part in term[1:])


def rename(term, table):
    """Replace names, nonces and holes by what `table` gives for them."""
    if term[0] in ("name", "nonce", "var"):
        return table.get(term, term)
    return (term[0],) + tuple(rename(part, table) for part in term[1:])


# ---- matching a pattern ----------------------------------------------------------------------------


def substitute(term, binding):
    if term[0] == "var":
        bound = binding.get(term[1])
        return substitute(bound, binding) if bound is not None else term
    if term[0] in ("name", "nonce"):
        return term
    return (term[0],) + tuple(substitute(part, binding) for part in term[1:])


def _occurs(hole, term, binding):
    if term[0] == "var" and term[1] in binding:
        term = substitute(term, binding)
    kind = term[0]
    if kind == "var":
        return term[1] == hole
    if kind in ("pair", "enc"):
        return _occurs(hole, term[1], binding) or _occurs(hole, term[2], binding)
    if kind == "sig":
        return _occurs(hole, term[1], binding)
    return False


def _bind(hole, term, binding):
    if term[0] == "var" and term[1] == hole:
        return binding
    if _occurs(hole, term, binding):
        return None
    extended = dict(binding)
    extended[hole] = term
    return extended


def match(a, b, binding):
    """Extend `binding` so that a and b become equal, or return None."""
    x = substitute(a, binding) if a[0] == "var" else a
    y = substitute(b, binding) if b[0] == "var" else b
    if x[0] == "var":
        return _bind(x[1], y, binding)
    if y[0] == "var":
        return _bind(y[1], x, binding)
    if x[0] != y[0]:
        return None
    kind = x[0]
    if kind in ("name", "nonce"):
        return binding if x[1] == y[1] else None
    if kind in ("pub", "priv"):
        return match(x[1], y[1], binding)
    if kind == "sig":
        first = match(x[2], y[2], binding)
        return None if first is None else match(x[1], y[1], first)
    first = match(x[1], y[1], binding)
    return None if first is None else match(x[2], y[2], first)


def _frozen(binding):
    return frozenset(binding.items())


# ---- the attacker ----------------------------------------------------------------------------------


def base_knowledge(agents, corrupt):
    terms = []
    for agent in agents:
        terms += [name(agent), pub(name(agent))]
    return terms + [priv(name(agent)) for agent in corrupt]


_ANALYSED = {}


def analyse(known):
    """Everything the attacker gets by splitting pairs and opening what it can, in order found."""
    known = tuple(known)
    if known in _ANALYSED:
        return _ANALYSED[known]
    facts, seen = [], set()

    def add(term):
        if term not in seen:
            seen.add(term)
            facts.append(term)

    for term in known:
        add(term)
    grew = True
    while grew:
        before = len(facts)
        index = 0
        while index < len(facts):
            term = facts[index]
            if term[0] == "pair":
                add(term[1])
                add(term[2])
            elif term[0] == "enc":
                key = term[2]
                if key[0] == "pub":
                    if priv(key[1]) in seen:
                        add(term[1])
                elif can_build(key, seen):
                    add(term[1])
            index += 1
        grew = len(facts) > before
    if len(_ANALYSED) > 20_000:
        _ANALYSED.clear()
    _ANALYSED[known] = facts
    return facts


def can_build(target, facts):
    """Can the attacker make `target` from the analysed facts?"""
    if target in facts:
        return True
    kind = target[0]
    if kind in ("name", "pub"):
        return True
    if kind == "pair":
        return can_build(target[1], facts) and can_build(target[2], facts)
    if kind == "enc":
        return can_build(target[2], facts) and can_build(target[1], facts)
    if kind == "sig":
        return priv(target[2]) in facts and can_build(target[1], facts)
    return False


def missing_part(term, facts):
    """The first part of `term` that the attacker cannot build."""
    if can_build(term, facts):
        return None
    kind = term[0]
    if kind == "enc":
        if can_build(term[2], facts):
            return missing_part(term[1], facts) or term
        return missing_part(term[2], facts) or term[2]
    if kind == "pair":
        return missing_part(term[1], facts) or missing_part(term[2], facts) or term
    if kind == "sig":
        return missing_part(term[1], facts) or term if priv(term[2]) in facts else priv(term[2])
    return term


_MOVES = {}


def moves(pattern, binding, known):
    """Every binding under which the attacker can deliver a complete message of this pattern.

    A hole is filled with one whole term that the attacker holds (or a name, for an identity
    hole); a compound part is built from its parts or forwarded whole.
    """
    cache_key = (pattern, _frozen(binding), tuple(known))
    if cache_key in _MOVES:
        return _MOVES[cache_key]
    facts = analyse(known)
    closure = set(facts)
    agents = []
    for term in facts:
        if term[0] == "name" and term not in agents:
            agents.append(term)

    def ways(part, sub):
        p = substitute(part, sub)
        found, seen = [], set()

        def record(candidate):
            if not can_build(substitute(p, candidate), closure):
                return
            key = _frozen(candidate)
            if key not in seen:
                seen.add(key)
                found.append(candidate)

        for term in facts:
            extended = match(p, term, sub)
            if extended is not None:
                record(extended)
        kind = p[0]
        if kind == "var":
            for term in agents if p[2] == "name" else facts:
                extended = match(p, term, sub)
                if extended is not None:
                    record(extended)
        elif kind in ("name", "pub"):
            record(sub)
        elif kind == "pair":
            for left in ways(p[1], sub):
                for both in ways(p[2], left):
                    record(both)
        elif kind == "enc":
            for key in ways(p[2], sub):
                for both in ways(p[1], key):
                    record(both)
        elif kind == "sig":
            if priv(p[2]) in closure:
                for body in ways(p[1], sub):
                    record(body)
        return found

    result, ground = [], set()
    for candidate in ways(pattern, binding):
        message = substitute(pattern, candidate)
        if is_ground(message) and message not in ground:
            ground.add(message)
            result.append(candidate)
    if len(_MOVES) > 20_000:
        _MOVES.clear()
    _MOVES[cache_key] = result
    return result


# ---- the protocol ------------------------------------------------------------------------------------

Role = namedtuple("Role", "actor peer steps")
Protocol = namedtuple("Protocol", "roles attacker agents corrupt goal guard_role guard_hole honest bound")


def needham_schroeder(fields=None, bound=STATE_CAP):
    """A starts a session with M. B answers whoever starts a session with it. M holds skM.

    Message 2 is {fields}_pk?I as B sends it. A checks the same fields from its own side: its nonce
    for ?na, its own name for ?I, its chosen peer M for B, and a hole ?nb for B's nonce.
    Without `fields` it is the original {?na, Nb}_pk?I.
    """
    A, B, M, Na, Nb = name("A"), name("B"), name("M"), nonce("Na"), nonce("Nb")
    na, nb, I = var("na"), var("nb"), var("I", "name")
    fields = list(fields or [na, Nb])
    seen_by_a = {na: Na, I: A, B: M, Nb: nb}
    initiator = Role("A", "M", (
        ("send", enc(tup(Na, A), pub(M))),
        ("recv", enc(tup(*[rename(f, seen_by_a) for f in fields]), pub(A))),
        ("send", enc(nb, pub(M))),
    ))
    responder = Role("B", "A", (
        ("recv", enc(tup(na, I), pub(B))),
        ("send", enc(tup(*fields), pub(I))),
        ("recv", enc(Nb, pub(B))),
    ))
    return Protocol((initiator, responder), "M", ("A", "B", "M"), ("M",), Nb, 1, "I", ("A", "B"), bound)


LOWE_FIELDS = (var("na"), nonce("Nb"), name("B"))

Replay = namedtuple("Replay", "legal refusal secret deceived reached wire peer")
Refusal = namedtuple("Refusal", "delivery kind receiver message expected missing")


def replay(proto, deliveries):
    """Play (receiver, message) deliveries. Honest agents send as soon as they can."""
    known = base_knowledge(proto.agents, proto.corrupt)
    progress = [0] * len(proto.roles)
    bindings = [{} for _ in proto.roles]
    wire = []

    def send_all(i):
        steps = proto.roles[i].steps
        while progress[i] < len(steps) and steps[progress[i]][0] == "send":
            message = substitute(steps[progress[i]][1], bindings[i])
            known.append(message)
            wire.append((proto.roles[i].actor, proto.attacker, message))
            progress[i] += 1

    for i in range(len(proto.roles)):
        send_all(i)
    refusal = None
    for number, (receiver, message) in enumerate(deliveries, start=1):
        i = next(index for index, role in enumerate(proto.roles) if role.actor == receiver)
        steps = proto.roles[i].steps
        if progress[i] >= len(steps):
            refusal = Refusal(number, "finished", receiver, message, None, None)
            break
        pattern = substitute(steps[progress[i]][1], bindings[i])
        facts = set(analyse(known))
        if not can_build(message, facts):
            refusal = Refusal(number, "unbuildable", receiver, message, None, missing_part(message, facts))
            break
        if match(pattern, message, bindings[i]) is None:
            refusal = Refusal(number, "mismatch", receiver, message, pattern, None)
            break
        move = next((m for m in moves(pattern, bindings[i], known) if substitute(steps[progress[i]][1], m) == message), None)
        if move is None:
            refusal = Refusal(number, "whole-term", receiver, message, pattern, None)
            break
        bindings[i] = move
        progress[i] += 1
        wire.append((proto.attacker, receiver, message))
        send_all(i)

    secret = can_build(proto.goal, set(analyse(known)))
    peer = bindings[proto.guard_role].get(proto.guard_hole)
    deceived = peer is not None and peer[0] == "name" and peer[1] in proto.honest
    legal = refusal is None
    return Replay(legal, refusal, secret, deceived, legal and secret and deceived, wire, peer)


Search = namedtuple("Search", "found bound_hit expanded bound trace")


def search(proto):
    """Breadth-first search over every interleaving, until the goal, an empty frontier or the cap."""
    roles = proto.roles

    def goal_reached(state):
        peer = state[1][proto.guard_role].get(proto.guard_hole)
        if peer is None or peer[0] != "name" or peer[1] not in proto.honest:
            return False
        return can_build(proto.goal, set(analyse(state[2])))

    def key(state):
        progress, bindings, known, _ = state
        return (progress, tuple(_frozen(b) for b in bindings), frozenset(Counter(known).items()))

    start = (tuple(0 for _ in roles), tuple({} for _ in roles), tuple(base_knowledge(proto.agents, proto.corrupt)), ())
    queue, visited, expanded = deque([start]), {key(start)}, 0

    def trace_of(state):
        return [(roles[i].actor, proto.attacker, m) if way == "send" else (proto.attacker, roles[i].actor, m)
                for i, way, m in state[3]]

    if goal_reached(start):
        return Search(True, False, expanded, proto.bound, [])

    while queue:
        if expanded >= proto.bound:
            return Search(False, True, expanded, proto.bound, [])
        state = queue.popleft()
        expanded += 1
        progress, bindings, known, history = state
        for i, role in enumerate(roles):
            if progress[i] >= len(role.steps):
                continue
            way, template = role.steps[progress[i]]
            if way == "send":
                message = substitute(template, bindings[i])
                successors = [(bindings[i], message, known + (message,))]
            else:
                pattern = substitute(template, bindings[i])
                successors = [(m, substitute(template, m), known) for m in moves(pattern, bindings[i], known)]
            for binding, message, now_known in successors:
                after = list(progress)
                after[i] += 1
                new_bindings = list(bindings)
                new_bindings[i] = binding
                successor = (tuple(after), tuple(new_bindings), now_known, history + ((i, way, message),))
                if goal_reached(successor):
                    return Search(True, False, expanded, proto.bound, trace_of(successor))
                k = key(successor)
                if k not in visited:
                    visited.add(k)
                    queue.append(successor)
    return Search(False, False, expanded, proto.bound, [])


_SEARCHES = {}


def search_repair(fields, bound=STATE_CAP):
    """Renaming does not change what the search finds, so one search answers every game."""
    cache_key = (tuple(fields), bound)
    if cache_key not in _SEARCHES:
        _SEARCHES[cache_key] = search(needham_schroeder(fields, bound))
    return _SEARCHES[cache_key]


# ---- names for one game -------------------------------------------------------------------------------


def draw_names():
    letters = random.SystemRandom().sample(NAME_POOL, 3)
    return Names(letters[0], letters[1], letters[2],
                 f"N{letters[0].lower()}_{secrets.token_hex(2)}", f"N{letters[1].lower()}_{secrets.token_hex(2)}")


def _tables(names):
    """This game's atoms -> the rules' atoms, and back."""
    to_lab = {}
    for field in Names._fields:
        make = nonce if field.endswith("nonce") else name
        to_lab[make(getattr(names, field))] = make(getattr(LAB, field))
    return to_lab, {lab: own for own, lab in to_lab.items()}


def _say(term, names):
    return show(rename(term, _tables(names)[1]))


# ---- reading answers ------------------------------------------------------------------------------------

HOLES = {"na": var("na"), "I": var("I", "name")}


def _tokens(text):
    tokens, index = [], 0
    while index < len(text):
        character = text[index]
        if character in " \t":
            index += 1
        elif character in "{}[],_?":
            tokens.append(("punct", character))
            index += 1
        elif character.isascii() and character.isalpha():
            end = index + 1
            while end < len(text) and text[end].isascii() and (text[end].isalnum() or text[end] == "_"):
                end += 1
            tokens.append(("ident", text[index:end]))
            index = end
        elif character in "\n\r":
            raise ValueError("a line break cannot appear in a message; write each message on one line")
        else:
            raise ValueError(f'the character "{character}" cannot appear in a message')
    return tokens


def parse_message(text, names, holes):
    """Read the page's notation into a term with the rules' atoms."""
    to_lab = _tables(names)[0]
    words = {own[1]: lab for own, lab in to_lab.items()}
    tokens, at = _tokens(text), [0]

    def peek():
        return tokens[at[0]] if at[0] < len(tokens) else None

    def is_punct(symbol):
        return peek() == ("punct", symbol)

    def expect(symbol, after):
        if not is_punct(symbol):
            raise ValueError(f'write "{symbol}" {after}')
        at[0] += 1

    def hole():
        expect("?", "before a hole")
        token = peek()
        if token is None or token[0] != "ident":
            raise ValueError('write a name after "?", such as ?na or ?I')
        at[0] += 1
        if not holes:
            raise ValueError(f"?{token[1]} is a hole in a pattern; a message that the attacker sends is complete and has no holes")
        if token[1] not in HOLES:
            raise ValueError(f"?{token[1]} is not a hole of message 2; use ?na or ?I")
        return HOLES[token[1]]

    def atom():
        word = peek()[1]
        at[0] += 1
        if word in words:
            return words[word]
        if word[:2] in ("pk", "sk"):
            make = pub if word[:2] == "pk" else priv
            if word == word[:2] and is_punct("?"):
                return make(hole())
            owner = words.get(word[2:])
            if owner is not None and owner[0] == "name":
                return make(owner)
        raise ValueError(f'"{word}" is not a name, nonce or key of this game')

    def key():
        if is_punct("?"):
            return hole()
        if peek() is None or peek()[0] != "ident":
            raise ValueError('write a key after "}_", such as pkT')
        return atom()

    def signer():
        token = peek()
        if token is None or token[0] != "ident" or not token[1].startswith("sk"):
            raise ValueError('write the private key of the signer after "]_", such as skT')
        made = atom()
        if made[0] != "priv":
            raise ValueError('write the private key of the signer after "]_", such as skT')
        return made[1]

    def item(depth):
        if depth > MAX_DEPTH:
            raise ValueError(f"a message may nest at most {MAX_DEPTH} braces and brackets")
        if is_punct("{"):
            at[0] += 1
            body = items(depth + 1)
            expect("}", "to close the encryption")
            expect("_", 'after "}", followed by a key such as pkT')
            return enc(body, key())
        if is_punct("["):
            at[0] += 1
            body = items(depth + 1)
            expect("]", "to close the signature")
            expect("_", 'after "]", followed by a private key such as skT')
            return sig(body, signer())
        if is_punct("?"):
            return hole()
        if peek() is not None and peek()[0] == "ident":
            return atom()
        if peek() is not None:
            raise ValueError(f'"{peek()[1]}" cannot start a message part')
        raise ValueError("the message ends too early")

    def items(depth):
        found = [item(depth)]
        while is_punct(","):
            at[0] += 1
            found.append(item(depth))
        return found[0] if len(found) == 1 else tup(*found)

    if not tokens:
        raise ValueError("the message is empty")
    term = items(0)
    if at[0] < len(tokens):
        raise ValueError(f'"{tokens[at[0]][1]}" is left over after the message')
    return term


def read_deliveries(answer, names):
    """["T: {...}_pkT", ...] -> [(receiver, message)] with the rules' atoms. Broken rules raise."""
    if not isinstance(answer, (list, tuple)):
        raise TypeError(f'build_input(oracle) must return a list of deliveries (list[str]), for example ["T: {{Nq_3f0a, Q}}_pkT"].')
    if len(answer) > MAX_DELIVERIES:
        raise ValueError(f"Return at most {MAX_DELIVERIES} deliveries.")
    receivers = {names.initiator: LAB.initiator, names.responder: LAB.responder}
    deliveries = []
    for number, entry in enumerate(answer, start=1):
        where = f"Delivery {number}"
        if not isinstance(entry, str):
            if isinstance(entry, bytes):
                raise TypeError(f'{where} is bytes. Write each delivery as text (str), for example "{names.responder}: {{...}}_pk{names.responder}".')
            raise TypeError(f'{where} must be text (str), such as "{names.responder}: {{...}}_pk{names.responder}".')
        if len(entry) > MAX_DELIVERY_TEXT:
            raise ValueError(f"{where} is longer than {MAX_DELIVERY_TEXT} characters.")
        receiver, colon, message = entry.partition(":")
        receiver = receiver.strip(" \t") if colon else ""
        if receiver not in receivers:
            raise ValueError(f'{where} must start with the agent who receives it and a colon: "{names.initiator}: ..." or "{names.responder}: ...".')
        try:
            deliveries.append((receivers[receiver], parse_message(message, names, holes=False)))
        except ValueError as error:
            raise ValueError(f"{where}: {error}.") from None
    return deliveries


def _check_field(term, names):
    own = name(LAB.responder)
    plain = (var("na"), var("I", "name"), own, nonce(LAB.responder_nonce), pub(own), pub(var("I", "name")))
    if term[0] == "sig":
        if term[2] != own:
            raise ValueError(f"the responder can sign only with its own key, sk{names.responder}")
        if term[1] not in plain:
            raise ValueError("sign one plain field: ?na, ?I, a name, a nonce or a public key")
        return
    if term in plain:
        return
    if term[0] == "pair":
        raise ValueError("write one field per list item")
    if term[0] == "enc":
        raise ValueError("message 2 is already encrypted for ?I; a field cannot be another encryption")
    if term[0] == "priv":
        raise ValueError("an agent never sends a private key")
    if term[0] == "nonce":
        raise ValueError(f"the responder does not know {_say(term, names)} by that name; it knows the nonce it received as ?na")
    raise ValueError(f"the responder can name only itself ({names.responder}) or the partner named in the first message (?I)")


def read_fields(answer, names):
    """["?na", "Nt_91c2", ...] -> the fields of message 2 with the rules' atoms. Broken rules raise."""
    if not isinstance(answer, (list, tuple)):
        raise TypeError(f'build_input(oracle) must return the fields of message 2 as a list of texts (list[str]), for example ["?na", "{names.responder_nonce}", "..."].')
    if not MIN_FIELDS <= len(answer) <= MAX_FIELDS:
        raise ValueError(f"Return from {MIN_FIELDS} to {MAX_FIELDS} fields: ?na, {names.responder_nonce} and at most {MAX_FIELDS - MIN_FIELDS} added fields.")
    fields = []
    for number, entry in enumerate(answer, start=1):
        where = f"Field {number}"
        if not isinstance(entry, str):
            if isinstance(entry, bytes):
                raise TypeError(f'{where} is bytes. Write each field as text (str), such as "?na".')
            raise TypeError(f'{where} must be text (str), such as "?na".')
        if len(entry) > MAX_FIELD_TEXT:
            raise ValueError(f"{where} is longer than {MAX_FIELD_TEXT} characters.")
        try:
            term = parse_message(entry, names, holes=True)
            _check_field(term, names)
        except ValueError as error:
            raise ValueError(f'{where} ("{entry}"): {error}.') from None
        fields.append(term)
    if fields[:2] != [var("na"), nonce(LAB.responder_nonce)]:
        raise ValueError(f"Keep the two fields of message 2 first, in this order: ?na, {names.responder_nonce}. Add your fields after them.")
    return fields


# ---- judging ---------------------------------------------------------------------------------------------


def _refusal_text(refusal, names):
    who = _say(name(refusal.receiver), names)
    head = f"Delivery {refusal.delivery} gives {who} the message {_say(refusal.message, names)}."
    if refusal.kind == "finished":
        return f"{head} {who} has already finished its run and receives nothing more."
    if refusal.kind == "unbuildable":
        return (f"{head} The attacker cannot build it from what it holds at this point: it cannot get {_say(refusal.missing, names)}. "
                "It can split pairs, open messages for its own key, encrypt with any public key and forward whole messages it has seen.")
    if refusal.kind == "mismatch":
        return f"{head} {who} expects a message of the form {_say(refusal.expected, names)}, so it refuses this one."
    return (f"{head} In this checker the attacker fills each hole of {_say(refusal.expected, names)} with one whole term "
            "that it already holds, such as a name, a nonce or a message that it has seen. It does not put a list or a newly built message into one hole.")


TITLES = {
    "finished": "This agent has finished its run",
    "unbuildable": "The attacker cannot build this message",
    "mismatch": "The receiver refused this message",
    "whole-term": "A hole takes one whole term",
}


def judge_attack(deliveries, names, repaired=None):
    """Lowe's relay wins when it is legal, leaks the nonce, deceives the responder and fails on the repair."""
    vulnerable = replay(needham_schroeder(), deliveries)
    fixed = replay(repaired or needham_schroeder(LOWE_FIELDS), deliveries)
    attacker, responder, secret_name = names.attacker, names.responder, names.responder_nonce
    if vulnerable.legal and vulnerable.secret and vulnerable.deceived and not fixed.reached:
        repaired_says = (f"Lowe's repaired protocol refuses the same deliveries: {_refusal_text(fixed.refusal, names)}" if fixed.refusal
                         else f"On Lowe's repaired protocol the same deliveries do not give {attacker} the nonce.")
        return Result(True, "Secret leaked through a relay",
                      f"{attacker} learned {secret_name}, and {responder} believes it is talking to {_say(vulnerable.peer, names)}. "
                      f"No encryption was broken. {repaired_says}")
    if not vulnerable.legal:
        return Result(False, TITLES[vulnerable.refusal.kind], _refusal_text(vulnerable.refusal, names))
    if not vulnerable.secret:
        return Result(False, "The attacker does not know the secret",
                      f"No delivery was refused, but at the end {attacker} still cannot get {secret_name}. "
                      "A message encrypted for an honest agent can be opened only by that agent. "
                      f"Which honest agent could open {responder}'s answer and then send its contents to {attacker}?")
    if not vulnerable.deceived:
        partner = _say(vulnerable.peer, names) if vulnerable.peer is not None else "nobody"
        return Result(False, "The responder knew it was talking to the attacker",
                      f"{attacker} learned {secret_name}, but {responder} ran this session with {partner}. "
                      f"A secret that {responder} gives to the partner it chose is not a leak. "
                      f"{responder} must believe that it is talking to an honest agent.")
    return Result(False, "The repaired protocol leaked too",
                  "These deliveries also reach the goal on the repaired protocol, so they do not show the flaw that the repair removes.")


def message_two(fields, names):
    return _say(enc(tup(*fields), pub(var("I", "name"))), names)


def judge_repair(fields, names, bound=STATE_CAP):
    """A repair wins when the search empties its frontier without finding an attack."""
    found = search_repair(fields, bound)
    attacker, responder, secret_name = names.attacker, names.responder, names.responder_nonce
    message = message_two(fields, names)
    if not found.found and not found.bound_hit:
        return Result(True, "No attack within the state cap",
                      f"With message 2 = {message}, the lab's search expanded {found.expanded:,} states and emptied its frontier. "
                      f"In none of them does {attacker} learn {secret_name} while {responder} believes it is talking to an honest agent. "
                      "This holds for this model with one run of each role. It is not a proof for any number of runs.")
    if found.found:
        steps = "; ".join(f"{_say(name(a), names)} → {_say(name(b), names)} : {_say(m, names)}" for a, b, m in found.trace)
        return Result(False, "The checker still finds an attack", f"With message 2 = {message}, the search found this trace: {steps}.")
    return Result(False, "The search stopped at its state cap",
                  f"The search expanded {found.bound:,} states and work remained. An unfinished search shows no attack, "
                  "but it does not show that none exists, so it does not count as a repair.")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, names=None, repaired=None, bound=STATE_CAP):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._names = names or draw_names()
        self._repaired = repaired
        self._bound = bound
        self._calls = 0

    def info(self, *arguments):
        """This game's agents, nonces, protocol steps and goal. Free, at most 8 calls."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        if arguments and not (len(arguments) == 1 and arguments[0] in (None, [], ())):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        n = self._names
        proto = needham_schroeder()

        def script(role):
            return [("send " if way == "send" else "receive ") + _say(term, n) for way, term in role.steps]

        return {
            "initiator": n.initiator,
            "responder": n.responder,
            "attacker": n.attacker,
            "initiator_nonce": n.initiator_nonce,
            "responder_nonce": n.responder_nonce,
            "initiator_script": script(proto.roles[0]),
            "responder_script": script(proto.roles[1]),
            "attacker_knows": [_say(t, n) for t in base_knowledge(proto.agents, proto.corrupt)],
            "goal": f"{n.attacker} learns {n.responder_nonce} while {n.responder} believes it is talking to an honest agent "
                    f"({n.initiator} or {n.responder}), not to {n.attacker}.",
            "message_2_fields": ["?na", n.responder_nonce],
        }

    def finish(self, answer):
        if self._exercise == "lowe-attack":
            return judge_attack(read_deliveries(answer, self._names), self._names, self._repaired)
        return judge_repair(read_fields(answer, self._names), self._names, self._bound)


def create_game(exercise):
    return Game(exercise)
