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

## When to Use It

- To build intuition for **why symbolic analysis matters**: it searches the attack space you did not think of.
- To see the **precise distinction** between a protocol-logic flaw and a broken cipher — the cipher never breaks here.
- **Do NOT** use it to conclude a real protocol is secure. "No attack in bound" is not a proof, and the perfect-crypto abstraction hides entire attack classes (timing, padding, key recovery, implementation bugs). For those, see the linked labs.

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

## Related Demos

- [crypto-lab-diffie-hellman-mitm](https://systemslibrarian.github.io/crypto-lab-diffie-hellman-mitm/) — the DH man-in-the-middle, broken by hand; here a machine finds it.
- [crypto-lab-kerberos](https://systemslibrarian.github.io/crypto-lab-kerberos/) — carries a hand-built Lowe-style reflection panel.
- [crypto-lab-padding-oracle](https://systemslibrarian.github.io/crypto-lab-padding-oracle/) · [crypto-lab-timing-oracle](https://systemslibrarian.github.io/crypto-lab-timing-oracle/) — attacks this symbolic model structurally cannot see.

## Build & Verify

See [the symbolic engine](src/symbolic/) for the state transition system, the term algebra, and the attacker's deduction rules.

- **Unit, invariant & KAT tests: 52** (Vitest, colocated `src/**/*.test.ts`), run in CI before every deploy — including randomized property tests for unification soundness, analysis monotonicity, DH-key commutativity, search determinism, and bound-monotonicity, plus engine-derived repair-diagnostic checks.
- **Preset outcome checks: 4** — two expected secrecy witnesses and two expected exhaustions of the configured model (`src/symbolic/search.test.ts`):
  1. **Needham-Schroeder Public Key → Lowe's attack found**, matching the five-message prefix of Lowe's six-message interleaving, up to the point the attacker holds `Nb` (Lowe, 1995).
  2. **Needham-Schroeder-Lowe → configured secrecy frontier exhausted without a witness.**
  3. **Naive Diffie-Hellman → MITM found** (the attacker learns the secret sent under the "shared" key).
  4. **Signed Diffie-Hellman → configured secrecy frontier exhausted without a witness.** The model's signature check rejects a substituted share.
- **Accessibility gate:** `@axe-core/playwright` scans the production build for zero WCAG 2.1 A/AA violations in **both** themes, driving the full demo (attack, fix, DH, Kerberos link) so every dynamic region is scanned. The GitHub Pages deploy is blocked on any violation.

## Performance

The search uses deterministic breadth-first order within each configured scenario. The counter reports how many states were expanded before finding a witness, exhausting the frontier, or stopping at the state cap. This is a work count for the model. It does not measure elapsed time in the browser. A brief presentation pause precedes the verdict unless reduced motion is enabled.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

- **Authentication protocol construction.** Roger M. Needham, Michael D. Schroeder. Using encryption for authentication in large networks of computers. Communications of the ACM 21(12), pp. 993–999, 1978. [doi:10.1145/359657.359659](https://doi.org/10.1145/359657.359659). The original Needham–Schroeder authentication-protocol publication.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.
