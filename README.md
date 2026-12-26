# Protocol Checker

**Dolev-Yao symbolic analysis · automated attack discovery**

Choose a protocol preset and check its secrecy goal. The checker can find a trace that reaches the goal, exhaust the configured model, or stop at the state cap with cases still unexplored.

> Not production crypto — a teaching demo. The symbolic engine and the attacks it finds are real, but the model is a deliberate abstraction. See **What Can Go Wrong** for exactly what it does and does not prove.

## What It Is

The **Dolev-Yao model** (1983) treats each message as a *term* made from names, nonces, keys, pairs, and encryptions. The network adversary can intercept messages and send terms it can assemble from its knowledge. An honestly generated fresh nonce stays unknown until the model reveals it. An encryption `{m}_k` remains opaque unless the corresponding decryption key can be derived under the model’s rules. The ciphertext’s intended recipient does not determine which keys are known.

The lab asks whether the attacker can derive a particular secret term. Peer authentication is a
separate property and needs its own goal. Secrecy is a reachability question. The workbench sets
the role instances and search limit, then explores the reachable states under those assumptions.
Each part of the engine is inspectable:
In the signed-share preset, signatures cover individual shares. Complete key-exchange authentication has additional properties and requires separate goals. For comparison, [TLS 1.3 §4.4.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.3) signs a context-specific handshake transcript in CertificateVerify.

- **`src/symbolic/terms.ts`** — the term algebra and the one modelled equation (`g^ab = g^ba`).
- **`src/symbolic/unify.ts`** — first-order unification with occurs-check (how a role matches an incoming message).
- **`src/symbolic/intruder.ts`** — the attacker: analysis (`DEC`, `SPLIT`) and synthesis (`PAIR`, `ENC`, `SIGN`, `DH`, `KDF`, `FWD`), each a named rule.
- **`src/symbolic/search.ts`** — the bounded reachability search (breadth-first, deterministic).

The headline result is **Lowe's 1995 attack on Needham-Schroeder Public Key**, rediscovered live: the machine is told the protocol and the goal, never the attack.

The **Challenge** at the end of the page turns this around: you write Lowe's attack yourself in Python, as a list of messages that the lab's attacker rules must accept, and then you examine the responder identity check in the repaired model. The result distinguishes an exhausted finite secrecy search from one that reaches its state cap with work remaining.

The Needham–Schroeder presets assume that public keys are already known. The three
messages shown correspond to messages 3, 6, and 7 of the original seven-message
protocol. [Lowe's 1995 paper, p. 132](https://doi.org/10.1016/0020-0190(95)00144-2)
uses the same restriction, leaving out the four key-distribution messages.

**Security model:** symbolic / perfect-cryptography, bounded sessions, in the ProVerif/Tamarin lineage — *not* a computational (provable-security) analysis. **Not production tooling.**

## Exhibits

1. **The checker.** Pick a protocol and press Run. The search can find a witness, exhaust the configured model without a witness, or reach its state cap while the frontier still has work. The last outcome is inconclusive.
2. **Verdict separation.** Perfect cryptography is an assumption of the symbolic model. The separate workbench verdict starts idle and changes only after a run. The library evaluates its presets independently at page load. A witnessed flaw has an alarm indicator; only a completed search without a witness receives the model-scoped checkmark.
3. **The Lowe attack, discovered live.** Load Needham-Schroeder Public Key, read its displayed secrecy goal, and run. The trace comes back:

   ```
   A → M : {Na, A}_pkM     A honestly starts a session with M
   M → B : {Na, A}_pkB     M replays it to B, impersonating A
   B → M : {Na, Nb}_pkA    B responds, believing it is A
   M → A : {Na, Nb}_pkA    M forwards it; A accepts, it is addressed to her
   A → M : {Nb}_pkM        A hands M the nonce
   ```
4. **The two-session diagram.** The trace, redrawn as three lanes — honest initiator, attacker, honest responder — with each message tinted by which of the attacker's *two* sessions it belongs to. You watch M forward the same opaque ciphertext out of one session and into the other, and the deceived party's belief ("believes peer = A · actually M") is shown in alarm. Synced to the stepper.
5. **The repair in the workbench.** Tick *"Message 2 includes the responder's identity B"* and rerun the search. The added identity check blocks the illustrated relay. The workbench reports whether it exhausted the configured finite secrecy model without a witness. [Lowe proposed the repair in 1995](https://doi.org/10.1016/0020-0190(95)00144-2) and [analyzed it with FDR in 1996](https://doi.org/10.1007/3-540-61042-1_43).
6. **The attacker-knowledge panel.** Step through the trace and watch the attacker's known-term set grow. The full trace stays visible and each step highlights and identifies the current message. The panel lists starting facts even when there is no witness trace. In a trace, derived terms carry a rule label (`intercept`, `DEC`, `SPLIT`, …), and the leaked goal is flagged — so nothing here is magic; every deduction is auditable.
7. **Visible search work.** Before Run, the scenario shows the configured role-instance count and expansion cap. The status counts states taken from the queue, matching receive candidates before deduplication, and the maximum depth of generated paths, measured in send and receive steps.
8. **The protocol library.** Needham-Schroeder PK (attack), Needham-Schroeder-Lowe (configured secrecy search exhausted without a witness), Naive Diffie-Hellman (MITM found), Signed Diffie-Hellman (secrecy goal in the bounded model), and a toy Kerberos entry that links to the sibling **crypto-lab-kerberos** lab rather than rebuilding it.
9. **The honesty panel.** The checker assumes perfect cryptography. An exhausted frontier supports a result for the chosen secrecy goal and finite session model. A nonempty frontier at the state cap leaves that goal inconclusive. It links the side-channel and implementation labs whose attacks it structurally cannot see.
10. **The Challenge.** Two Python exercises on the Needham-Schroeder preset: write the attacker's deliveries for Lowe's relay, then inspect the repaired model and distinguish frontier exhaustion from a search that reaches its cap. See **Challenge** below.

## Challenge: Lowe's relay and Lowe's repair, in Python

The panel at the end of the page runs your Python program in the browser against fresh games. Every game gives the three agents new one-letter names (never A, B or M, which the exhibits above use for fixed roles) and the two nonces new names, so a program must read them with `oracle.info()`. The game translates your messages back to the lab's own names and judges them with the lab's own code: `produce`, `canSynth`, `closureSet` and `unify` from `src/symbolic/intruder.ts` and `unify.ts`, and `runSearch` from `search.ts`, on the presets from `protocol.ts`. The game is in `src/challenge/needham-schroeder.ts`.

- **What your program receives.** `oracle.info()` (free, at most 8 calls) returns the agents' names (`initiator`, `responder`, `attacker`), the two nonce names, both agents' steps (`initiator_script`, `responder_script`), what the attacker knows at the start (names, public keys, its own private key), the goal and `message_2_fields`.
- **Exercise 1, Lowe's attack.** `def build_input(oracle) -> list[str]` returns up to 8 deliveries such as `"T: {Nq_3f0a, Q}_pkT"` (receiver, colon, message in the page's notation). Honest agents send as soon as they can. You win when every delivery is a move that the lab's attacker can make (`produce` offers exactly that message), the attacker can then derive the responder's nonce, the responder believes that it is talking to an honest agent (the preset's guard), and the same deliveries fail against the Needham-Schroeder-Lowe preset.
- **Exercise 2, Lowe's repair.** `def build_input(oracle) -> list[str]` returns the fields of message 2: `?na`, the responder's nonce, then up to 3 added fields (`?na`, `?I`, the responder's name or nonce, `pk` of the responder or of `?I`, or one of these signed by the responder). The initiator checks the same fields from its own side. You win when `runSearch` on that protocol empties its frontier within 60,000 states without a witness. The fields `?na, Nb, B` build exactly the lab's Needham-Schroeder-Lowe preset. One search answers every game with the same message 2, because renaming the agents changes nothing for the search. A finite search is not a proof.
- **Predicted results.** The worked answers win 10 of 10 games. The starters win none: the attack starter returns no deliveries, and the repair starter returns the original message 2, where the search finds Lowe's trace. The controls win none: opening the attacker's own session with the responder leaks the nonce but deceives no one, and adding `?I` leaves the relayed answer valid for the initiator. A program that adds one of the six plain fields at random wins about one game in three.
- **The kit.** `python/` holds the same games for your own computer (`python3 run_game.py starters/lowe_attack.py`), with an independent Python version of the attacker rules and the search, starters, worked answers, and tests against `python/fixtures/needham-schroeder.json`. That fixture is written by hand from Paulson's Isabelle theories `NS_Public_Bad.thy` and `NS_Public.thy` and Tamarin's `NSPK3.spthy` and `NSLPK3.spthy`. Run only your own or trusted Python files. The native runner executes them with your local account’s permissions.

## When to Use It

- To build intuition for **why symbolic analysis matters**: it searches the attack space you did not think of.
- To see the **precise distinction** between a protocol-logic flaw and a broken cipher — the cipher never breaks here.
- **Do NOT** use it to conclude a real protocol is secure. An exhausted search supports the selected secrecy goal in the configured finite model. The perfect-crypto abstraction leaves out entire attack classes (timing, padding, key recovery, implementation bugs). For those, see the linked labs.

## Live Demo

**https://systemslibrarian.github.io/crypto-lab-protocol-checker/**

Run the Needham-Schroeder search, read the attack trace, step the knowledge panel to watch the attacker derive `Nb`, then tick the Lowe fix and rerun to check whether the configured search for the same secrecy goal exhausts its frontier without finding a witness. Switch to Diffie-Hellman and toggle signatures to see the same story for key exchange.

## What Can Go Wrong

The model is an abstraction, and its limits are the point of the lab:

- **Perfect cryptography.** Encryption is opaque — no key recovery, no algebraic leakage, no side channels, no timing, no implementation bugs. Every attack in [timing-oracle](https://systemslibrarian.github.io/crypto-lab-timing-oracle/), [power-trace](https://systemslibrarian.github.io/crypto-lab-power-trace/), [kem-trap](https://systemslibrarian.github.io/crypto-lab-kem-trap/), and [padding-oracle](https://systemslibrarian.github.io/crypto-lab-padding-oracle/) is invisible to this checker.
- **Bounded search.** The preset fixes a finite session model, and a separate state cap limits its exploration. Check whether the frontier emptied before interpreting the absence of a witness.
- **One equation only.** The single algebraic property modelled is `g^ab = g^ba` (a canonical unordered DH key). No XOR, no partial-DH unification, no broader equational theory.
- **Not provable security.** This checker draws conclusions within its finite symbolic model. Tamarin can prove properties for unbounded sessions in a specified symbolic model when its proof search succeeds. CryptoVerif reasons about computational security under stated primitive assumptions.

## Real-World Usage

Symbolic verifiers such as **ProVerif** and **Tamarin** reason about specified goals under formal protocol and adversary models. The [Tamarin manual, Chapter 1](https://tamarin-prover.com/manual/master/book/001_introduction.html), lists TLS as an application and distinguishes unbounded symbolic proof search from finding a counterexample. The search can also fail to terminate. Lowe [reported the flaw in 1995](https://doi.org/10.1016/0020-0190(95)00144-2) and [published his FDR analysis in 1996](https://doi.org/10.1007/3-540-61042-1_43). This lab illustrates the example with its own bounded search engine. This demo is a miniature, hand-rolled engine in that lineage, built for transparency rather than scale.

## How to Run Locally

```bash
npm install
npm run dev        # http://localhost:5173
npm test           # Vitest unit tests + spec KATs
npm run build      # typecheck + production build
npm run preview    # serve the production build on :4317
npm run test:a11y  # axe-core WCAG 2.1 AA gate, both themes (needs a build first)
```

## Build & Verify

See [the symbolic engine](src/symbolic/) for the state transition system, the term algebra, and the attacker's deduction rules.

- **Unit, invariant & KAT tests: 66** (Vitest, colocated `src/**/*.test.ts`, 12 of them for the Challenge game in `src/challenge/needham-schroeder.test.ts`), run in CI before every deploy — including randomized property tests for unification soundness, analysis monotonicity, DH-key commutativity, search determinism, and bound-monotonicity, plus engine-derived repair-diagnostic checks.
- **Preset outcome checks: 4** — two expected secrecy witnesses and two expected exhaustions of the configured model (`src/symbolic/search.test.ts`):
  1. **Needham-Schroeder Public Key → Lowe's attack found**, matching the five-message prefix of Lowe's six-message interleaving, up to the point the attacker holds `Nb` (Lowe, 1995).
  2. **Needham-Schroeder-Lowe → configured secrecy frontier exhausted without a witness.**
  3. **Naive Diffie-Hellman → MITM found** (the attacker learns the secret sent under the "shared" key).
  4. **Signed Diffie-Hellman → configured secrecy frontier exhausted without a witness.** The model's signature check rejects a substituted share.
- **Challenge checks:** 18 Python kit tests (`npm run test:python`, part of `npm test`), 15 browser tests in `e2e/challenge.spec.ts` (part of `npm run test:a11y`), and 60 deliberate mistakes in `scripts/challenge-mutations.mjs` that the unit tests must catch (`npm run test:challenge-mutations`).
- **Accessibility gate:** `@axe-core/playwright` scans the production build for zero WCAG 2.1 A/AA violations in **both** themes, driving the full demo (attack, fix, DH, Kerberos link) so every dynamic region is scanned. The GitHub Pages deploy is blocked on any violation.

## Performance

The search uses deterministic breadth-first order within each configured scenario. The counter reports how many states were expanded before finding a witness, exhausting the frontier, or stopping at the state cap. This is a work count for the model. It does not measure elapsed time in the browser. A brief presentation pause precedes the verdict unless reduced motion is enabled.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Authentication protocol construction.** Roger M. Needham, Michael D. Schroeder. Using encryption for authentication in large networks of computers. Communications of the ACM 21(12), pp. 993–999, 1978. [doi:10.1145/359657.359659](https://doi.org/10.1145/359657.359659). The original Needham–Schroeder authentication-protocol publication.
- **Dolev–Yao attacker model.** Danny Dolev, Andrew C. Yao. On the security of public key protocols. IEEE Transactions on Information Theory 29(2), pp. 198–208, 1983. [doi:10.1109/tit.1983.1056650](https://doi.org/10.1109/tit.1983.1056650). Formulates models in which an active saboteur can impersonate another user or alter the messages sent, and gives algorithms for determining protocol security in them: the attacker that this checker’s intruder rules implement.
- **Lowe’s attack on Needham-Schroeder.** Gavin Lowe. An attack on the Needham-Schroeder public-key authentication protocol. Information Processing Letters 56(3), pp. 131–133, 1995. [doi:10.1016/0020-0190(95)00144-2](https://doi.org/10.1016/0020-0190(95)00144-2). Gives an attack on the Needham-Schroeder public-key authentication protocol: the relay that the checker’s search rediscovers on the Needham-Schroeder preset and that the Challenge’s first exercise asks you to write.
- **Lowe’s attack and fix, with FDR.** Gavin Lowe. Breaking and fixing the Needham-Schroeder public-key protocol using FDR. Tools and Algorithms for the Construction and Analysis of Systems (TACAS 1996), Lecture Notes in Computer Science, pp. 147–166, 1996. [doi:10.1007/3-540-61042-1_43](https://doi.org/10.1007/3-540-61042-1_43). Breaks the Needham-Schroeder public-key protocol and fixes it, using FDR: read it with the checker’s repair option, which reruns the lab’s own search on the repaired protocol, and with the Challenge’s second exercise.
- **Design principles for protocols.** Martín Abadi, Roger M. Needham. Prudent engineering practice for cryptographic protocols. IEEE Symposium on Security and Privacy, pp. 122–136, 1994. [doi:10.1109/risp.1994.296587](https://doi.org/10.1109/risp.1994.296587). Informal principles for designing cryptographic protocols that would have avoided a considerable number of published errors, shown on examples from the literature: background for the repair, which makes message 2 name the responder.
- **Authenticated key exchange.** Whitfield Diffie, Paul C. van Oorschot, Michael J. Wiener. Authentication and authenticated key exchanges. Designs, Codes and Cryptography 2(2), pp. 107–125, 1992. [doi:10.1007/bf00124891](https://doi.org/10.1007/bf00124891). Treats authentication and authenticated key exchange: the problem behind the two Diffie-Hellman presets, where the search finds a man in the middle in the naive exchange and none within its bound once each share is signed.
- **Bounded-process protocol analysis.** Jonathan K. Millen, Vitaly Shmatikov. Constraint solving for bounded-process cryptographic protocol analysis. Proceedings of the 8th ACM Conference on Computer and Communications Security (CCS 2001), pp. 166–175, 2001. [doi:10.1145/501983.502007](https://doi.org/10.1145/501983.502007). Solves the reachability problem for cryptographic protocols with a bounded number of processes and non-atomic keys by a simple constraint satisfaction procedure: another route to the question this checker answers by searching states up to a cap.
- **Cryptographically sound proof of the repair.** Michael Backes, Birgit Pfitzmann. A cryptographically sound security proof of the Needham-Schroeder-Lowe public-key protocol. FST TCS 2003: Foundations of Software Technology and Theoretical Computer Science, Lecture Notes in Computer Science, pp. 1–12, 2003. [doi:10.1007/978-3-540-24597-1_1](https://doi.org/10.1007/978-3-540-24597-1_1). Gives a cryptographically sound security proof of the Needham-Schroeder-Lowe protocol, the repaired protocol that the checker’s search explores: a proof, where this lab offers a bounded search that assumes perfect cryptography.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [DH MITM](https://systemslibrarian.github.io/crypto-lab-diffie-hellman-mitm/)
- [Kerberos v5](https://systemslibrarian.github.io/crypto-lab-kerberos/)
- [AKE Ladder](https://systemslibrarian.github.io/crypto-lab-ake-ladder/)
- [Padding Oracle](https://systemslibrarian.github.io/crypto-lab-padding-oracle/)
- [Timing Oracle](https://systemslibrarian.github.io/crypto-lab-timing-oracle/)

<!-- END GENERATED RELATED DEMOS -->

The page and these two lists share `src/reading.json` and `src/related.json`. Run `npm run reading:write` after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
