"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "needham-schroeder.json").read_text(encoding="utf-8"))
NAMES = oracle.Names("Q", "T", "X", "Nq_3f0a", "Nt_91c2")
FILES = {"lowe-attack": "lowe_attack.py", "lowe-repair": "lowe_repair.py"}


def tree(term):
    """The fixture's nested-list form: ["enc", body, key], ["var", "I", "name"], ..."""
    if term[0] in ("name", "nonce"):
        return list(term)
    if term[0] == "var":
        return ["var", term[1]] + ([term[2]] if term[2] else [])
    return [term[0]] + [tree(part) for part in term[1:]]


def relay(n):
    return [f"{n.responder}: {{{n.initiator_nonce}, {n.initiator}}}_pk{n.responder}",
            f"{n.initiator}: {{{n.initiator_nonce}, {n.responder_nonce}}}_pk{n.initiator}"]


def open_session(n):
    return [f"{n.responder}: {{{n.initiator_nonce}, {n.attacker}}}_pk{n.responder}", relay(n)[1]]


def replay(answer, names=NAMES, proto=None):
    return oracle.replay(proto or oracle.needham_schroeder(), oracle.read_deliveries(answer, names))


class FixtureTests(unittest.TestCase):
    def test_the_page_notation_is_read_as_the_fixture_writes_it(self):
        for row in FIXTURE["parse"]:
            term = oracle.parse_message(row["text"], oracle.LAB, holes=True)
            self.assertEqual(tree(term), row["tree"], row["text"])
            self.assertEqual(oracle.show(term).replace(" ", ""), row["text"].replace(" ", ""))

    def test_the_published_attack_and_the_controls_are_judged_as_derived(self):
        lowe = replay(FIXTURE["lowe_attack"]["deliveries"], oracle.LAB)
        self.assertEqual([f"{a} -> {b} : {oracle.show(m)}" for a, b, m in lowe.wire], FIXTURE["lowe_attack"]["wire"])
        fixed = replay(FIXTURE["lowe_attack"]["deliveries"], oracle.LAB, oracle.needham_schroeder(oracle.LOWE_FIELDS))
        self.assertEqual(fixed.refusal.delivery, FIXTURE["lowe_attack"]["repaired_refuses_delivery"])
        for case in ("lowe_attack", "open_session", "no_relay"):
            row, result = FIXTURE[case], replay(FIXTURE[case]["deliveries"], oracle.LAB)
            self.assertEqual((result.legal, result.secret, result.deceived), (row["legal"], row["secret"], row["deceived"]), case)
            if "responder_peer" in row:
                self.assertEqual(oracle.show(result.peer), row["responder_peer"])

    def test_the_published_repairs_get_the_derived_verdicts(self):
        lowe = oracle.needham_schroeder(oracle.LOWE_FIELDS)
        self.assertEqual(oracle.show(lowe.roles[1].steps[1][1]), FIXTURE["repaired_message_2"]["responder_sends"])
        self.assertEqual(oracle.show(lowe.roles[0].steps[1][1]), FIXTURE["repaired_message_2"]["initiator_expects"])
        for row in FIXTURE["repairs"]:
            fields = oracle.read_fields(row["fields"], oracle.LAB)
            self.assertEqual(oracle.search_repair(fields).found, row["attack"], row["fields"])


class RuleTests(unittest.TestCase):
    def test_each_win_condition_of_the_attack_matters_on_its_own(self):
        first, second = relay(NAMES)
        self.assertEqual(oracle.Game("lowe-attack", NAMES).finish([first, second]).title, "Secret leaked through a relay")
        self.assertEqual(oracle.Game("lowe-attack", NAMES).finish([first, second, second]).title, "This agent has finished its run")
        self.assertEqual(oracle.Game("lowe-attack", NAMES).finish([first]).title, "The attacker does not know the secret")
        self.assertEqual(oracle.Game("lowe-attack", NAMES).finish(open_session(NAMES)).title,
                         "The responder knew it was talking to the attacker")
        leaky = oracle.Game("lowe-attack", NAMES, repaired=oracle.needham_schroeder())
        self.assertEqual(leaky.finish([first, second]), (False, "The repaired protocol leaked too",
                         "These deliveries also reach the goal on the repaired protocol, so they do not show the flaw that the repair removes."))

    def test_a_delivery_must_be_a_move_of_the_attacker(self):
        def kind(answer):
            refusal = replay(answer).refusal
            return refusal and refusal.kind
        self.assertIsNone(kind(relay(NAMES)))
        self.assertEqual(kind(["Q: {Nq_3f0a, Nt_91c2}_pkQ"]), "unbuildable")
        self.assertEqual(replay(["Q: {Nq_3f0a, Nt_91c2}_pkQ"]).refusal.missing, oracle.nonce("Nb"))
        self.assertEqual(replay(["T: [Nq_3f0a]_skT"]).refusal.missing, oracle.priv(oracle.name("B")))
        self.assertEqual(kind(["T: {Nq_3f0a, Q}_pkX"]), "mismatch")
        self.assertEqual(kind(["T: {Q, T, Q}_pkT"]), "whole-term")
        self.assertEqual(kind(["T: {{Q}_pkT, Q}_pkT"]), "whole-term")
        self.assertEqual([oracle.show(m) for _, _, m in replay(relay(NAMES)[:1]).wire], ["{Na, A}_pkM", "{Na, A}_pkB", "{Na, Nb}_pkA"])

    def test_each_win_condition_of_the_repair_matters_on_its_own(self):
        def title(fields, **options):
            return oracle.Game("lowe-repair", NAMES, **options).finish(fields).title
        self.assertEqual(title(["?na", "Nt_91c2", "T"]), "No attack within the state cap")
        self.assertEqual(title(["?na", "Nt_91c2", "?I"]), "The checker still finds an attack")
        self.assertEqual(title(["?na", "Nt_91c2", "T"], bound=100), "The search stopped at its state cap")
        self.assertEqual(oracle.search_repair(oracle.read_fields(["?na", "Nt_91c2", "T"], NAMES), 100).expanded, 100)

    def test_the_explanations_use_this_games_names(self):
        won = oracle.Game("lowe-repair", NAMES).finish(["?na", "Nt_91c2", "T"])
        self.assertEqual(won.detail, "With message 2 = {?na, Nt_91c2, T}_pk?I, the lab's search expanded 5,264 states and emptied its "
                         "frontier. In none of them does X learn Nt_91c2 while T believes it is talking to an honest agent. This holds "
                         "for this model with one run of each role. It is not a proof for any number of runs.")
        lost = oracle.Game("lowe-repair", NAMES).finish(["?na", "Nt_91c2"])
        self.assertEqual(lost.detail, "With message 2 = {?na, Nt_91c2}_pk?I, the search found this trace: Q → X : {Nq_3f0a, Q}_pkX; "
                         "X → T : {Nq_3f0a, Q}_pkT; T → X : {Nq_3f0a, Nt_91c2}_pkQ; X → Q : {Nq_3f0a, Nt_91c2}_pkQ; "
                         "Q → X : {Nt_91c2}_pkX.")
        refused = oracle.Game("lowe-attack", NAMES).finish(["T: {Nq_3f0a, Q}_pkX"])
        self.assertEqual(refused, (False, "The receiver refused this message", "Delivery 1 gives T the message {Nq_3f0a, Q}_pkX. "
                                   "T expects a message of the form {?na, ?I}_pkT, so it refuses this one."))

    def test_wrong_answers_are_errors_never_losses(self):
        attack_errors = (
            ("T: {Nq_3f0a, Q}_pkT", "list of deliveries"),
            ([relay(NAMES)[0]] * 9, "at most 8 deliveries"),
            ([b"T: Q"], "Delivery 1 is bytes"),
            ([["T", "Q"]], "Delivery 1 must be text"),
            (["T: " + "{" * 7 + "Q" + "}_pkT" * 7], "at most 6 braces"),
            (["T: {" + "Q, " * 100 + "Q}_pkT"], "longer than 300 characters"),
            (["X: {Nq_3f0a, Q}_pkX"], "must start with the agent who receives it"),
            (["T: {?na, Q}_pkT"], "no holes"),
            (["T: {Na, Q}_pkT"], '"Na" is not a name, nonce or key of this game'),
            (["T: {Nq_3f0a, Q}pkT"], 'write "_" after "}"'),
            (["T: g^Nq_3f0a"], 'the character "^"'),
            (["T: {Nq_3f0a, Q}_pkT\n"], "Delivery 1: a line break cannot appear in a message"),
            (["T: [Q]_pkT"], "private key of the signer"),
        )
        for answer, says in attack_errors:
            with self.assertRaisesRegex((TypeError, ValueError), says.replace("(", r"\(").replace("^", r"\^")):
                oracle.Game("lowe-attack", NAMES).finish(answer)
        repair_errors = (
            (["?na"], "from 2 to 5 fields"),
            (["?na", "Nt_91c2", "T", "T", "T", "T"], "from 2 to 5 fields"),
            (["?na", "Nt_91c2", "[" + " " * 60 + "T]_skT"], "longer than 60 characters"),
            (["Nt_91c2", "?na", "T"], "Keep the two fields of message 2 first"),
            (["?na", "Nt_91c2", "Q"], "can name only itself"),
            (["?na", "Nt_91c2", "Nq_3f0a"], "does not know Nq_3f0a by that name"),
            (["?na", "Nt_91c2", "skT"], "never sends a private key"),
            (["?na", "Nt_91c2", "T, ?I"], "one field per list item"),
            (["?na", "Nt_91c2", "{T}_pk?I"], "cannot be another encryption"),
            (["?na", "Nt_91c2", "[T]_sk?I"], "only with its own key, skT"),
            (["?na", "Nt_91c2", "[[T]_skT]_skT"], "sign one plain field"),
            (["?na", "Nt_91c2", "?nb"], "not a hole of message 2"),
            (["?na", "Nt_91c2", 7], "Field 3 must be text"),
        )
        for answer, says in repair_errors:
            with self.assertRaisesRegex((TypeError, ValueError), says.replace("(", r"\(").replace("[", r"\[")):
                oracle.Game("lowe-repair", NAMES).finish(answer)
        self.assertEqual(oracle.Game("lowe-attack", NAMES).finish([]).title, "The attacker does not know the secret")

    def test_info_gives_public_facts_only_and_every_game_is_new(self):
        game = oracle.Game("lowe-attack", NAMES)
        facts = game.info()
        self.assertEqual(facts["attacker_knows"], ["Q", "pkQ", "T", "pkT", "X", "pkX", "skX"])
        self.assertEqual(facts["responder_script"], ["receive {?na, ?I}_pkT", "send {?na, Nt_91c2}_pk?I", "receive {Nt_91c2}_pkT"])
        self.assertEqual(facts["message_2_fields"], ["?na", "Nt_91c2"])
        with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
            game.info("please")
        busy = oracle.Game("lowe-attack", NAMES)
        for _ in range(oracle.INFO_LIMIT):
            busy.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            busy.info()
        games = [oracle.create_game("lowe-attack").info() for _ in range(2)]
        self.assertNotEqual(games[0], games[1])
        for facts in games:
            self.assertFalse({facts["initiator"], facts["responder"], facts["attacker"]} & set("ABM"))
        drawn = {oracle.draw_names() for _ in range(30)}
        self.assertEqual(len(drawn), 30)
        self.assertGreater(len({n.initiator for n in drawn}), 5)
        self.assertGreater(len({n.responder_nonce[-4:] for n in drawn}), 20)
        for n in drawn:
            self.assertEqual(len({n.initiator, n.responder, n.attacker}), 3)
            self.assertFalse({n.initiator, n.responder, n.attacker} & set("ABMGIKNO"))
            self.assertRegex(n.responder_nonce, f"^N{n.responder.lower()}_[0-9a-f]{{4}}$")


class ProgramTests(unittest.TestCase):
    def test_solutions_win_fresh_games_and_the_controls_do_not(self):
        for exercise, file in FILES.items():
            start = run_game.load_program(ROOT / "solutions" / file)
            for _ in range(2):
                self.assertTrue(run_game.play(start(), exercise).won, exercise)
        attack = (ROOT / "solutions" / "lowe_attack.py").read_text(encoding="utf-8")
        control = attack.replace("enc([na, a], b)", "enc([na, m], b)")
        self.assertNotEqual(control, attack)
        repair = (ROOT / "solutions" / "lowe_repair.py").read_text(encoding="utf-8")
        wrong = repair.replace('+ [b]', '+ ["?I"]')
        self.assertNotEqual(wrong, repair)
        for exercise, source in (("lowe-attack", control), ("lowe-repair", wrong)):
            namespace = {}
            exec(compile(source, exercise, "exec"), namespace)
            self.assertFalse(run_game.play(namespace["build_input"], exercise).won, exercise)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, file, line in (
            ("solutions", "lowe_attack.py", "lowe-attack: 1/1 wins"),
            ("starters", "lowe_attack.py", "lowe-attack: 0/1 wins"),
            ("starters", "lowe_repair.py", "lowe-repair: 0/1 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / file), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
