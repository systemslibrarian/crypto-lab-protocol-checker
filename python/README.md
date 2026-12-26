# Protocol Checker Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-protocol-checker/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

Run only your own or trusted Python files. The native runner executes the selected file with your
local account’s permissions, including access to files and the network available to that account.

## Start here

1. Open `starters/lowe_attack.py` and read it. It prints what the game gives you.
2. Run it. It returns no deliveries, so it wins no games yet.

   ```sh
   python3 run_game.py starters/lowe_attack.py
   ```

3. Change the program until it wins. Then do the same with `starters/lowe_repair.py`.

On Windows, type `py` instead of `python3`.

## The protocol and the attacker

Three agents run the Needham-Schroeder public-key protocol. A nonce is a new random value that an
agent makes for one run. Every game gives the agents new one-letter names (never A, B or M, which the
checker on the page uses), and their nonces new names such as `Nq_3f0a`. Read the names with
`oracle.info()`.

- The initiator starts a session with the attacker: it sends `{its nonce, its name}` encrypted with
  the attacker's public key. Then it waits for `{its nonce, ?nb}` encrypted with its own key, and it
  sends `?nb` back to the attacker.
- The responder waits for `{?na, ?I}` encrypted with its own key. It answers `{?na, its nonce}`
  encrypted for `?I`, and waits for its nonce back.
- The attacker carries every message. It knows every name, every public key and its own private key.
  It can split pairs, open messages encrypted for its own key, put known values into pairs and
  encryptions, and forward whole messages it has seen. It cannot open a message encrypted for
  someone else. It fills a hole such as `?na` with one whole term that it holds.

Messages are written as on the page: `{x, y}_pkT` is x and y encrypted with the public key of T,
`pkT` and `skT` are keys, `[x]_skT` is x signed by T, and `?na`, `?I` are holes in a pattern.
Spaces do not matter.

## The two exercises

| File | Your program returns | You win when |
| --- | --- | --- |
| `lowe_attack.py` | up to 8 deliveries, such as `["T: {Nq_3f0a, Q}_pkT", ...]` | every delivery is a move the attacker can make, the attacker learns the responder's nonce, the responder believes it is talking to an honest agent, and Lowe's repaired protocol refuses the same deliveries |
| `lowe_repair.py` | the fields of message 2: `"?na"`, the responder's nonce and up to 3 added fields | the search over every order of messages, one run of each role, empties its frontier within 60,000 states without finding an attack |

A delivery starts with the agent who receives it and a colon. Honest agents send their next message
as soon as they can. An added field in message 2 is `?na`, `?I`, the responder's name, its nonce,
the public key of the responder or of `?I`, or one of these signed by the responder, such as
`[?I]_skT`. The initiator checks the same fields from its own side: its own nonce for `?na`, its own
name for `?I`, the partner it chose for the responder's name, and any value for the responder's nonce.

`oracle.info()` is free, up to 8 calls per game. It returns `initiator`, `responder`, `attacker`,
`initiator_nonce`, `responder_nonce`, `initiator_script`, `responder_script`, `attacker_knows`, `goal`
and `message_2_fields`. An answer in the wrong format stops the run with an error. It never counts
as a win.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games. The first search of a repair can take a second; the next games
reuse its result, because new names change nothing for the search.

Your program runs in a separate Python process. The runner keeps the game state and exposes the
oracle methods through the classroom interface. The file you select still runs with your local
account’s permissions, including its access to files and the network. Run only your own or
trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run. Stopped games are excluded from the win and loss counts.

The search tries every order of the messages and, at each step, every message that the attacker can
deliver under the rules above. The frontier is the list of states that the search still has to look
at. A search that finds no attack covers this model with one run of each role, up to its cap. It is
not a proof that the protocol is secure for any number of runs.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: the protocol, the attacker's rules, the search and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read them.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The protocol here is a symbolic model for teaching. It treats encryption as perfect and checks
one property, the secrecy of one nonce.
