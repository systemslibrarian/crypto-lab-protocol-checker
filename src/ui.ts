/**
 * ui.ts — the interactive lab.
 *
 * The one core interaction: pick a protocol, press Run, and watch the *real*
 * bounded search return a witness, exhaust the model, or reach its state cap.
 * Toggling the repair resets the selected workbench until the learner reruns it.
 */

import { runSearch, SearchResult, TraceStep } from './symbolic/search.ts';
import { protocolById, Protocol } from './symbolic/protocol.ts';
import { analyse, baseKnowledge, RULE_TEXT, Fact } from './symbolic/intruder.ts';
import { explainRepair } from './symbolic/explain.ts';
import { canon, pretty } from './symbolic/terms.ts';
import { searchOutcome } from './search-verdict.ts';

const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

interface LibEntry {
  key: string;
  label: string;
  spec: string;
  base: string; //  protocol id when the fix is OFF
  fixed?: string; //  protocol id when the fix is ON
  fix?: { title: string; sub: string };
  link?: { href: string; note: string };
  blurb: string;
}

const SIBLING = (slug: string) => `https://systemslibrarian.github.io/crypto-lab-${slug}/`;

const LIBRARY: LibEntry[] = [
  {
    key: 'ns',
    label: 'Needham-Schroeder (public key)',
    spec: 'NSPK 1978 · Lowe 1995',
    base: 'ns-pk',
    fixed: 'ns-lowe',
    fix: {
      title: "Message 2 includes the responder's identity B",
      sub: "Lowe's 1995 fix. One field. Tick it and re-run the identical search.",
    },
    blurb:
      'The famous one. A mutual-authentication handshake whose flaw hid in plain sight for seventeen years.',
  },
  {
    key: 'dh',
    label: 'Diffie-Hellman key exchange',
    spec: 'unauthenticated · signed',
    base: 'dh-naive',
    fixed: 'dh-signed',
    fix: {
      title: 'Sign each Diffie-Hellman share',
      sub: 'Check each share with the expected signer’s public key in this model.',
    },
    blurb:
      'You broke this by hand in the diffie-hellman-mitm lab. Here a machine finds the man in the middle by searching.',
  },
  {
    key: 'kerberos',
    label: 'Kerberos (toy exchange)',
    spec: 'ticket handshake',
    base: '',
    link: {
      href: SIBLING('kerberos'),
      note: 'A Lowe-style reflection on a Kerberos-shaped exchange is built by hand as a panel in the Kerberos lab. Rather than rebuild it here, this entry links to the sibling demo.',
    },
    blurb: 'A ticket-granting exchange. The adjacent attack already lives in the Kerberos lab.',
  },
];

// Abstract protocol schema for display (the roles' messages, not the concrete
// attack scenario). `changed` marks the message the fix rewrites.
const SCHEMA: Record<string, { text: string; changed?: boolean }[]> = {
  'ns-pk': [
    { text: 'A → B : {Na, A}_pkB' },
    { text: 'B → A : {Na, Nb}_pkA', changed: true },
    { text: 'A → B : {Nb}_pkB' },
  ],
  'ns-lowe': [
    { text: 'A → B : {Na, A}_pkB' },
    { text: 'B → A : {Na, Nb, B}_pkA', changed: true },
    { text: 'A → B : {Nb}_pkB' },
  ],
  'dh-naive': [
    { text: 'A → B : g^a' },
    { text: 'B → A : g^b' },
    { text: 'A → B : {secret}_K   where K = (g^b)^a', changed: true },
  ],
  'dh-signed': [
    { text: 'A → B : g^a, [g^a]_skA', changed: true },
    { text: 'B → A : g^b, [g^b]_skB', changed: true },
    { text: 'A → B : {secret}_K   where K = (g^b)^a' },
  ],
};

interface State {
  entryKey: string;
  fixOn: boolean;
  result: SearchResult | null;
  revealing: boolean;
  step: number; //  -1 = before any message; else index into trace
}

const state: State = { entryKey: 'ns', fixOn: false, result: null, revealing: false, step: -1 };

function currentEntry(): LibEntry {
  return LIBRARY.find((e) => e.key === state.entryKey)!;
}

function currentProtocolId(): string {
  const e = currentEntry();
  return state.fixOn && e.fixed ? e.fixed : e.base;
}

// ---- DOM helpers ----------------------------------------------------------

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> = {},
  children: (Node | string)[] = [],
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [k, val] of Object.entries(attrs)) {
    if (k === 'class') node.className = val;
    else node.setAttribute(k, val);
  }
  for (const c of children) node.append(typeof c === 'string' ? document.createTextNode(c) : c);
  return node;
}

// ---- top-level mount ------------------------------------------------------

export function mountApp(root: HTMLElement): void {
  root.innerHTML = '';
  const shell = el('div', { class: 'page-shell' });

  shell.append(hero(), challengeCallout(), exhibitStrip());

  // WCAG 1.3.1 — the page's primary content needs a main landmark so assistive
  // tech can reach it directly instead of walking the hero first.
  const mainRegion = el('main');
  mainRegion.append(honestyPanel());
  mainRegion.append(introCard());
  mainRegion.append(labCard());
  mainRegion.append(libraryCard());
  mainRegion.append(scopeCard());
  shell.append(mainRegion);

  root.append(shell);
  render();
  wireExhibitStrip(shell);
}

function hero(): HTMLElement {
  const header = el('header', { class: 'cl-hero' });
  const main = el('div', { class: 'cl-hero-main' }, [
    el('h1', { class: 'cl-hero-title' }, ['Protocol Checker']),
    el('p', { class: 'cl-hero-sub' }, ['Dolev-Yao symbolic analysis · automated attack discovery']),
    el('p', { class: 'cl-hero-desc' }, [
      'Choose a protocol preset and check its secrecy goal. The checker can find a trace that reaches the goal, exhaust the configured model, or stop at the state cap with cases still unexplored.',
    ]),
  ]);
  const why = el('aside', { class: 'cl-hero-why', 'aria-label': 'Why it matters' }, [
    el('span', { class: 'cl-hero-why-label' }, ['WHY IT MATTERS']),
    el('p', { class: 'cl-hero-why-text' }, [
      'Lowe published the flaw in Needham–Schroeder in 1995. His 1996 follow-up used FDR to analyze the protocol and its repair.',
    ]),
  ]);
  header.append(main, why);
  return header;
}

/** The link to the Python Challenge, directly after the hero. */
function challengeCallout(): HTMLElement {
  return el('aside', { class: 'challenge-callout', 'aria-label': 'Student challenge' }, [
    el('a', { href: '#challenge' }, ['🎯 Challenge — write your own attack in Python and measure it →']),
  ]);
}

// ---- exhibit strip ----------------------------------------------------------

/** Every part of the page in order, Challenge last, named by the part's own heading. */
const STRIP: { id: string; title: string }[] = [
  { id: 'model-assumptions', title: 'This checker assumes perfect cryptography' },
  { id: 'what-is-this', title: 'The attacker owns the network' },
  { id: 'lab', title: 'Run the search' },
  { id: 'protocol-library', title: 'Each protocol, its goal, its verdict' },
  { id: 'checker-scope', title: 'Scope of the checker' },
  { id: 'challenge', title: 'Challenge' },
];

/** The jump menu every Crypto Lab page shares. The number is aria-hidden, so each link is named by its title alone. */
function exhibitStrip(): HTMLElement {
  const list = el('ol', { role: 'list' });
  STRIP.forEach((part, i) => {
    list.append(
      el('li', {}, [
        el('a', { class: 'exhibit-strip-item', href: `#${part.id}` }, [
          el('span', { class: 'exhibit-strip-num', 'aria-hidden': 'true' }, [String(i + 1).padStart(2, '0')]),
          ` ${part.title}`,
        ]),
      ]),
    );
  });
  return el('nav', { class: 'exhibit-strip', 'aria-label': 'Exhibits' }, [list]);
}

/** Mark the link of the part being read: the last part whose top has reached the line just under the sticky top bar. */
function wireExhibitStrip(shell: HTMLElement): void {
  const links = [...shell.querySelectorAll<HTMLAnchorElement>('.exhibit-strip a.exhibit-strip-item')];
  const markCurrent = (): void => {
    let current = -1;
    links.forEach((link, i) => {
      const target = document.getElementById(link.hash.slice(1));
      if (target && target.getBoundingClientRect().top <= 100) current = i;
    });
    links.forEach((link, i) => {
      if (i === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    });
  };
  markCurrent();
  window.addEventListener('scroll', markCurrent, { passive: true });
}

function honestyPanel(): HTMLElement {
  const panel = el('aside', {
    class: 'honesty',
    id: 'model-assumptions',
    'aria-label': 'Model assumptions and blind spot',
  });
  panel.append(
    el('h2', {}, ['This checker assumes perfect cryptography']),
    el('p', {}, [
      'The model treats encryption as opaque without the corresponding key. It includes the Diffie–Hellman equality for two parties computing the same shared key. It leaves out timing, side channels, and implementation bugs. An exhausted search supports a conclusion only for the selected goal and modeled scenario.',
    ]),
  );
  const list = el('ul', { class: 'blindspots' });
  for (const [slug, label] of [
    ['timing-oracle', 'timing-oracle'],
    ['power-trace', 'power-trace'],
    ['kem-trap', 'kem-trap'],
    ['padding-oracle', 'padding-oracle'],
  ] as const) {
    list.append(el('li', {}, [el('a', { href: SIBLING(slug) }, [label])]));
  }
  panel.append(list);
  return panel;
}

function introCard(): HTMLElement {
  const card = el('section', { class: 'card', id: 'what-is-this' });
  card.append(
    el('p', { class: 'kicker' }, ['What is this']),
    el('h2', {}, ['The attacker owns the network']),
    el('p', { class: 'lede' }, [
      'The network adversary can intercept messages and send terms it can assemble from its knowledge. An honestly generated nonce stays unknown until the model reveals it. A ciphertext can be opened only when the rules make the corresponding decryption key available. The model treats the cipher as opaque otherwise.',
    ]),
    el('p', {}, [
      'This workbench checks a secrecy goal: can the attacker learn the selected term? Peer authentication is a separate property that requires its own goal. The checker explores reachable states under the chosen scenario and explains every deduction with a named rule.',
    ]),
  );
  return card;
}

// ---- the lab --------------------------------------------------------------

function labCard(): HTMLElement {
  const card = el('section', { class: 'card', id: 'lab' });
  card.append(el('p', { class: 'kicker' }, ['The checker']), el('h2', {}, ['Run the search']));

  // protocol picker
  const select = el('select', { id: 'proto-select', 'aria-label': 'Choose a protocol' });
  for (const e of LIBRARY) {
    select.append(el('option', { value: e.key }, [`${e.label} — ${e.spec}`]));
  }
  select.value = state.entryKey;
  select.addEventListener('change', () => {
    state.entryKey = (select as HTMLSelectElement).value;
    document.querySelector<HTMLDetailsElement>('#lab-body .expert')?.removeAttribute('open');
    state.fixOn = false;
    retireRun();
    render();
  });

  const controls = el('div', { class: 'controls' }, [
    el('div', { class: 'field' }, [el('label', { for: 'proto-select' }, ['Protocol']), select]),
    runButton(),
  ]);
  card.append(controls);

  // dynamic body (schema, fix toggle, verdicts, workbench) rendered by render()
  card.append(el('div', { id: 'lab-body' }, [
    el('div', { id: 'lab-state' }),
    el('div', { id: 'search-announcement', role: 'status', 'aria-atomic': 'true' }),
    el('div', { id: 'lab-result' }),
    expertDetails(),
  ]));
  return card;
}

function runButton(): HTMLElement {
  const btn = el('button', { class: 'btn', id: 'run-btn', type: 'button' }, ['▶ Run search']);
  btn.addEventListener('click', runCurrent);
  return btn;
}

function scenarioAndGoal(proto: Protocol): HTMLElement {
  return el('p', { class: 'scenario-note' }, [
    el('strong', {}, ['Scenario: ']),
    proto.scenario,
    ' ',
    el('strong', {}, ['Goal: ']),
    `does the attacker learn ${pretty(proto.goal)}? (${proto.goalDesc}) `,
    `This preset has ${proto.instances.length} role instances and a cap of ${proto.bound.toLocaleString()} state expansions.`,
  ]);
}

// ---- the run --------------------------------------------------------------

let revealHandle = 0;

function retireRun(): void {
  window.clearTimeout(revealHandle);
  state.result = null;
  state.revealing = false;
  state.step = -1;
}

function runCurrent(): void {
  const entry = currentEntry();
  if (entry.link) return; // Kerberos is a link-only exhibit.
  retireRun();
  const result = runSearch(protocolById(currentProtocolId()));
  state.result = result;

  const reveal = (): void => {
    if (state.result !== result) return;
    state.revealing = false;
    state.step = result.trace.length - 1;
    render();
  };

  if (prefersReduced) {
    reveal();
    return;
  }
  // The synchronous search has finished. Keep its measured count stable while
  // the presentation gives the learner a moment before showing the result.
  state.revealing = true;
  render();
  revealHandle = window.setTimeout(reveal, 750);
}

// ---- render ---------------------------------------------------------------

function render(): void {
  const body = document.getElementById('lab-state');
  const explanation = document.querySelector<HTMLDetailsElement>('#lab-body .expert');
  const announcement = document.getElementById('search-announcement');
  const resultPane = document.getElementById('lab-result');
  if (!body || !explanation || !announcement || !resultPane) return;
  const active = document.activeElement;
  const focusedId = active && (body.contains(active) || resultPane.contains(active)) ? active.id : '';
  body.replaceChildren();
  resultPane.replaceChildren();
  const entry = currentEntry();

  // sync select + run button
  const select = document.getElementById('proto-select') as HTMLSelectElement | null;
  if (select) select.value = state.entryKey;
  const runBtn = document.getElementById('run-btn') as HTMLButtonElement | null;
  if (runBtn) runBtn.disabled = !!entry.link;
  explanation.hidden = !!entry.link;

  if (entry.link) {
    announcement.replaceChildren();
    body.append(linkOnlyBody(entry));
    refreshLibraryChips();
    return;
  }

  const proto = protocolById(currentProtocolId());

  // schema + fix toggle
  body.append(el('h3', {}, [`Protocol under test: ${proto.title}`]));
  body.append(schemaList(proto.id));
  if (entry.key === 'ns') {
    body.append(el('p', { id: 'ns-model-scope' }, [
      'Public keys are assumed known before this preset starts. Its three displayed messages correspond to messages 3, 6, and 7 of the original seven-message exchange. The other four distribute public keys. See ',
      el('a', { href: 'https://doi.org/10.1016/0020-0190(95)00144-2' }, ['Lowe’s 1995 paper']),
      ', p. 132.',
    ]));
  }
  body.append(scenarioAndGoal(proto));
  if (entry.fix && entry.fixed) body.append(fixToggle(entry));
  if (proto.id === 'dh-signed') {
    body.append(el('p', { id: 'signed-scope' }, [
      'This preset checks secrecy under the model’s signature rules. It does not check a peer-authentication goal or verify a complete authenticated key exchange. The signatures cover individual shares in this toy exchange.',
    ]));
  }


  // verdicts (two independent indicators) — always present, idle before a run
  const result = state.revealing ? null : state.result;
  body.append(verdictPanel(proto, result));

  // the man-in-the-middle diagram — the headline "show", synced to the stepper
  if (result?.found) body.append(ladderPanel(result, proto));

  // for a secure verdict on a repaired protocol: the engine-DERIVED reason
  if (searchOutcome(result) === 'exhausted') {
    const rp = repairPanel(entry);
    if (rp) body.append(rp);
  }

  // search status + workbench (only meaningful after a run)
  const status = searchStatus();
  if (announcement.textContent !== status.textContent) announcement.replaceChildren(status);
  if (result) resultPane.append(workbench(result, proto));

  if (focusedId === 'fix-toggle') {
    body.querySelector<HTMLInputElement>('#fix-toggle')?.focus();
  } else if (focusedId === 'trace-step-back' || focusedId === 'trace-step-forward') {
    const fallback = focusedId === 'trace-step-back' ? 'trace-step-forward' : 'trace-step-back';
    const replacement = resultPane.querySelector<HTMLButtonElement>(`#${focusedId}:enabled`)
      ?? resultPane.querySelector<HTMLButtonElement>(`#${fallback}:enabled`);
    replacement?.focus();
  }

  refreshLibraryChips();
}

function schemaList(protoId: string): HTMLElement {
  const ul = el('ul', { class: 'schema', 'aria-label': 'Protocol messages' });
  SCHEMA[protoId].forEach((m, i) => {
    const li = el('li', { class: m.changed ? 'changed' : '' });
    li.append(el('span', { class: 'num' }, [`${i + 1}.`]));
    const line = el('span', {}, [m.text]);
    if (m.changed) line.append(el('span', { class: 'tag' }, ['this message']));
    li.append(line);
    ul.append(li);
  });
  return ul;
}

function fixToggle(entry: LibEntry): HTMLElement {
  const wrap = el('div', { class: 'edit-toggle' });
  const cb = el('input', { type: 'checkbox', id: 'fix-toggle' }) as HTMLInputElement;
  cb.checked = state.fixOn;
  cb.addEventListener('change', () => {
    state.fixOn = cb.checked;
    document.querySelector<HTMLDetailsElement>('#lab-body .expert')?.removeAttribute('open');
    retireRun();
    render();
  });
  const label = el('label', { for: 'fix-toggle' }, [
    el('span', { class: 'edit-title' }, [entry.fix!.title]),
    el('span', { class: 'edit-sub' }, [entry.fix!.sub]),
  ]);
  wrap.append(cb, label);
  return wrap;
}

function verdictPanel(proto: Protocol, r: SearchResult | null): HTMLElement {
  const wrap = el('div', { class: 'verdicts' });

  // Indicator 1 — the cryptographic primitive. In this model it is ALWAYS
  // perfect: nothing here ever breaks encryption. This is deliberately NOT the
  // security verdict, and its colour never turns green-for-safe or red-for-bad.
  const crypto = el('div', { class: 'indicator indicator--crypto' });
  crypto.append(
    el('span', { class: 'ind-label' }, ['Cryptography model']),
    el('div', { class: 'ind-value' }, [
      el('span', { class: 'ind-icon', 'aria-hidden': 'true' }, ['🔒']),
      el('span', {}, ['Perfect cryptography assumed']),
    ]),
    el('p', { class: 'ind-note' }, [
      'The symbolic rules treat encryption as opaque without the corresponding key. This assumption applies before search and the workbench does not test a cipher implementation.',
    ]),
  );

  // Indicator 2 — the security verdict. Colour tracks SYSTEM INTEGRITY: an
  // attack found renders as ALARM even though "the crypto never broke" is true.
  let cls = 'indicator indicator--idle';
  let icon = '·';
  let text = 'Not run yet';
  let note = 'This workbench is idle. Press Run to search the selected model. The library evaluates its presets separately when the page loads.';
  if (state.revealing) {
    text = 'Awaiting display';
    note = 'The search has finished. The verdict appears after this brief pause.';
  } else if (r) {
    const outcome = searchOutcome(r);
    if (outcome === 'witness') {
      cls = 'indicator indicator--alarm';
      icon = '✗';
      text = 'ATTACK FOUND';
      note = `The attacker reaches the goal: ${proto.goalDesc}. The protocol logic — not the cipher — leaks it.`;
    } else if (outcome === 'capped') {
      icon = '!';
      text = 'Inconclusive — state cap reached';
      note = `No witness was found in the ${r.statesExplored.toLocaleString()} explored states. Unexplored states remain in this model.`;
    } else {
      cls = 'indicator indicator--ok';
      icon = '✓';
      const entry = currentEntry();
      const hasDerived = entry.fixed && state.fixOn && !!explainRepair(protocolById(entry.base), protocolById(entry.fixed));
      const reason = hasDerived ? 'The repair illustration explains the selected check below. ' : proto.secureReason ? `${proto.secureReason} ` : '';
      note = `${reason}The frontier emptied after ${r.statesExplored.toLocaleString()} states without a witness. This result applies to the configured finite model.`;
      text = 'No secrecy witness in this finite model';
    }
  }
  const verdict = el('div', { class: cls });
  verdict.append(
    el('span', { class: 'ind-label' }, ['Secrecy result']),
    el('div', { class: 'ind-value' }, [
      el('span', { class: 'ind-icon', 'aria-hidden': 'true' }, [icon]),
      el('span', {}, [text]),
    ]),
    el('p', { class: 'ind-note' }, [note]),
  );

  wrap.append(crypto, verdict);
  return wrap;
}

function searchStatus(): HTMLElement {
  const r = state.result;
  const box = el('div', {
    class: 'search-status',
    id: 'search-status',
  });
  if (!r) {
    box.append('Idle. The search explores interleavings of the configured sessions and candidate messages within the model.');
    return box;
  }
  if (state.revealing) {
    box.append(
      'Search finished. Expanded ',
      el('span', { class: 'stat-num' }, [r.statesExplored.toLocaleString()]),
      ' states. The result will appear shortly.',
    );
    return box;
  }
  box.append(
    'Expanded ',
    el('span', { class: 'stat-num' }, [r.statesExplored.toLocaleString()]),
    ' states, considered ',
    el('span', { class: 'stat-num' }, [r.injectionsTried.toLocaleString()]),
    ' matching receive candidates, and generated paths up to ',
    el('span', { class: 'stat-num' }, [String(r.searchDepth)]),
    ` steps deep (cap ${r.bound.toLocaleString()} state expansions). `,
    r.found
      ? 'One interleaving reached a state where the attacker knows the goal — nobody described this attack to the search; it was found by enumeration.'
      : r.boundHit
        ? 'Inconclusive. Unexplored states remain after reaching the cap.'
        : 'The frontier emptied without a witness in the configured finite model.',
  );
  return box;
}

// ---- workbench: trace stepper + attacker knowledge ------------------------

function workbench(r: SearchResult, proto: Protocol): HTMLElement {
  const wrap = el('div', { class: 'workbench' });
  wrap.append(tracePanel(r), knowledgePanel(r, proto));
  return wrap;
}

// ---- the man-in-the-middle diagram ---------------------------------------

// Three lanes: honest initiator (left) · attacker (middle) · honest responder
// (right). Each message is drawn between its two lanes, tinted by which of the
// attacker's TWO sessions it belongs to — making visible that M runs two
// sessions and bridges them. Synced to the trace stepper.
function ladderPanel(r: SearchResult, proto: Protocol): HTMLElement {
  const initiator = proto.instances[0];
  const responder = proto.instances[1];
  const lanes = [initiator.actor, proto.attacker, responder?.actor ?? '·'];
  const laneIdx = (n: string) => Math.max(0, lanes.indexOf(n));
  // Only actors that actually send/receive in this trace get a belief badge.
  const participants = new Set(r.trace.flatMap((s) => [s.from, s.to]));
  const belief = (inst: { actor: string; peer?: string } | undefined) =>
    inst && participants.has(inst.actor) ? beliefFor(inst, proto) : null;

  const panel = el('section', { class: 'card ladder-card' });
  panel.append(
    el('p', { class: 'kicker' }, ['The attack, as two sessions']),
    el('h3', {}, ['One attacker, two conversations']),
    el('p', {}, [
      `Every message crosses ${proto.attacker}. Read the two tinted columns as two separate sessions ${proto.attacker} runs at once — and watch it forward between them. The full sequence stays visible while the stepper highlights the current message.`,
    ]),
  );

  const grid = el('div', { class: 'ladder', role: 'group', 'aria-label': 'Man-in-the-middle message sequence' });

  // lane headers with belief badges
  const head = el('div', { class: 'ladder-head' });
  head.append(
    laneHead(initiator.actor, 'honest initiator', belief(initiator)),
    laneHead(proto.attacker, 'attacker · the man in the middle', null),
    responder
      ? laneHead(responder.actor, participants.has(responder.actor) ? 'honest responder' : 'responder · did not run', belief(responder))
      : el('div', { class: 'lane-head lane-empty' }, ['—']),
  );
  grid.append(head);

  const rows = el('ol', { class: 'ladder-rows' });
  r.trace.forEach((s, i) => {
    const from = laneIdx(s.from);
    const to = laneIdx(s.to);
    const lo = Math.min(from, to);
    const hi = Math.max(from, to);
    const rightSession = lo >= 1; //  message lives in the M↔responder session
    const shown = i <= state.step;
    const rung = el('li', {
      class: ['rung', rightSession ? 'rung-right' : 'rung-left', shown ? 'shown' : '', i === state.step ? 'current' : '']
        .join(' ')
        .trim(),
      'aria-current': i === state.step ? 'step' : 'false',
    });
    const bar = el('div', {
      class: `rung-bar ${to > from ? 'to-right' : 'to-left'}`,
      style: `grid-column:${lo + 1} / ${hi + 2};`,
    });
    bar.append(
      el('span', { class: 'rung-endpoints' }, [`${s.from} → ${s.to}`]),
      el('span', { class: 'rung-msg mono' }, [s.msgText]),
    );
    rung.append(bar);
    rows.append(rung);
  });
  grid.append(rows);
  panel.append(grid);

  // the deception, stated once, in alarm tone
  const deceived = [initiator, responder].filter((inst) => belief(inst)?.deceived);
  if (deceived.length) {
    const d = deceived[0]!;
    panel.append(
      el('p', { class: 'deception' }, [
        el('strong', {}, ['The deception: ']),
        `${d.actor} believes it is talking to ${d.peer}. It is talking to ${proto.attacker} — who never had to break a single cipher.`,
      ]),
    );
  }
  return panel;
}

interface Belief {
  peer: string;
  deceived: boolean;
  attacker: string;
}

function beliefFor(inst: { peer?: string } | undefined, proto: Protocol): Belief | null {
  if (!inst?.peer) return null;
  return { peer: inst.peer, deceived: inst.peer !== proto.attacker, attacker: proto.attacker };
}

function laneHead(actor: string, role: string, belief: Belief | null): HTMLElement {
  const cls = belief?.deceived ? 'lane-head lane-deceived' : 'lane-head';
  const head = el('div', { class: cls });
  head.append(el('span', { class: 'lane-name' }, [actor]), el('span', { class: 'lane-role' }, [role]));
  if (belief) {
    head.append(
      el('span', { class: 'lane-belief' }, [
        belief.deceived ? `believes peer = ${belief.peer}` : `peer = ${belief.peer}`,
      ]),
    );
    if (belief.deceived) head.append(el('span', { class: 'lane-belief lane-belief-real' }, [`actually ${belief.attacker}`]));
  }
  return head;
}

// ---- derived "why the repair holds" -------------------------------------

function repairPanel(entry: LibEntry): HTMLElement | null {
  if (!entry.fixed || !state.fixOn) return null;
  const d = explainRepair(protocolById(entry.base), protocolById(entry.fixed));
  if (!d) return null;

  const panel = el('section', { class: 'card repair-card' });
  panel.append(
    el('p', { class: 'kicker' }, ['How the modeled repair changes the receive check']),
    el('h3', {}, ['The engine shows its work']),
    el('p', {}, [
      'The completed search reports on the selected secrecy goal. This derivation examines one receive check using the model’s matching and message rules:',
    ]),
  );

  const steps = el('ol', { class: 'repair-steps' });
  steps.append(
    el('li', {}, [
      el('span', { class: 'repair-lead' }, [`${d.pivotActor} now checks message 2 against `]),
      el('code', { class: 'mono' }, [d.pivotPattern]),
      '.',
    ]),
    el('li', {}, [
      'The reply the attacker can relay from the responder is ',
      el('code', { class: 'mono' }, [d.honestReply]),
      '.',
    ]),
  );
  if (d.relayConflict) {
    steps.append(
      el('li', { class: 'repair-block' }, [
        'These no longer unify: the pattern requires ',
        el('code', { class: 'mono' }, [d.relayConflict.expected]),
        ' where the reply carries ',
        el('code', { class: 'mono' }, [d.relayConflict.got]),
        ` — so ${d.pivotActor} rejects it.`,
      ]),
    );
  }
  if (d.synthesisObstacle) {
    steps.append(
      el('li', { class: 'repair-block' }, [
        'To substitute its own share the attacker would have to present ',
        el('code', { class: 'mono' }, [d.synthesisObstacle.needed]),
        ` — but ${d.synthesisObstacle.reason}.`,
      ]),
    );
  }
  if (d.goalUnobtainable) {
    steps.append(
      el('li', {}, [
        'And it cannot build the needed message itself: ',
        el('code', { class: 'mono' }, [d.goalText]),
        ' is not in its knowledge (it is sealed where only an honest party can open it). ',
        el('span', { class: 'repair-conclusion' }, ['The search exhausted this finite model without a witness for the selected secrecy goal.']),
      ]),
    );
  }
  panel.append(steps);
  return panel;
}

function expertDetails(): HTMLElement {
  const d = el('details', { class: 'expert' });
  d.append(
    el('summary', {}, ['How the search actually works (for the curious)']),
    el('p', {}, [
      'A state is: how far each role instance has progressed and what its variables are bound to, plus the exact set of terms the attacker holds. From a state, the enabled moves are — an instance whose next step is a send emits its message (the attacker intercepts it), and an instance whose next step is a receive fires once for every message the attacker can compose that matches the expected pattern.',
    ]),
    el('p', {}, [
      'The attacker composes messages with a fixed rule set: it can split pairs and decrypt anything it holds the key for (analysis), and it can pair, encrypt under any public key, sign with a private key it holds, build a DH share or session key, or simply forward a term it already has (synthesis). Forwarding is the subtle one — it lets the attacker relay an opaque ciphertext it cannot read, which is exactly how Lowe’s attack passes B’s reply through A.',
    ]),
    el('p', {}, [
      'The breadth-first search deduplicates full states. It stops when it finds a witness, exhausts the modeled frontier, or reaches the state cap with work remaining. A capped result is inconclusive. Expansions count states taken from the queue for processing. The receive counter counts matches before deduplication, and depth counts send and receive steps in generated paths. A witness gives a shortest trace in this transition model. Everything is in ',
      el('span', { class: 'mono' }, ['src/symbolic/']),
      ' and covered by unit tests and four preset outcome checks. Two presets have a secrecy witness. For the paired repaired presets, the checks expect the configured search to exhaust without one.',
    ]),
  );
  d.append(el('p', {}, [
    'If the search finds a witness, the full trace stays visible. Stepping highlights the current message and updates the knowledge set for that point.',
  ]));
  return d;
}

function tracePanel(r: SearchResult): HTMLElement {
  const panel = el('div', { class: 'panel' });
  panel.append(
    el('h3', {}, [
      r.found ? 'Attack trace' : 'No trace',
      el('span', { class: 'hint' }, [r.found ? 'every message crosses the attacker' : '—']),
    ]),
  );

  if (!r.found) {
    panel.append(
      el('p', {}, [
        r.boundHit
          ? 'The search reached its cap before it could finish. There is no witness from the explored prefix to replay.'
          : 'The modeled frontier was exhausted with no witness. There is nothing to replay.',
      ]),
    );
    return panel;
  }

  // NOT `role="region"`. Putting an explicit role on a <ul> REPLACES its
  // implicit `list` role, which orphans every <li> inside it — axe's `listitem`
  // rule fired on all of them, in every state that has a trace. `tabindex="0"`
  // is what WCAG 2.1.1 actually needs here (this list is `max-height: 24rem;
  // overflow: auto` and routinely longer), and `aria-label` is permitted on a
  // list, so the label survives without costing the semantics.
  const list = el('ul', {
    class: 'trace',
    tabindex: '0',
    'aria-label': 'Attack message trace',
  });
  r.trace.forEach((s, i) => list.append(traceItem(s, i)));
  panel.append(list);
  panel.append(
    el('p', { class: 'ind-note' }, [
      'The full trace stays visible. Stepping highlights the current message and updates the knowledge set for that point.',
    ]),
    stepper(r),
  );
  return panel;
}

function traceItem(s: TraceStep, i: number): HTMLElement {
  const shown = i <= state.step;
  const cls = ['', shown ? 'shown' : '', i === state.step ? 'current' : ''].join(' ').trim();
  const li = el('li', { class: cls, 'aria-current': i === state.step ? 'step' : 'false' });
  li.append(
    el('div', { class: 'wire' }, [
      `${s.from} `,
      el('span', { class: 'arrow' }, ['→']),
      ` ${s.to} : ${s.msgText}`,
    ]),
    el('div', { class: 'note' }, [s.note]),
  );
  return li;
}

function stepper(r: SearchResult): HTMLElement {
  const bar = el('div', { class: 'stepper' });
  const prev = el('button', { id: 'trace-step-back', class: 'btn btn--ghost', type: 'button' }, ['◀ Step back']) as HTMLButtonElement;
  const next = el('button', { id: 'trace-step-forward', class: 'btn btn--ghost', type: 'button' }, ['Step ▶']) as HTMLButtonElement;
  prev.disabled = state.step <= -1;
  next.disabled = state.step >= r.trace.length - 1;
  prev.addEventListener('click', () => {
    state.step = Math.max(-1, state.step - 1);
    render();
  });
  next.addEventListener('click', () => {
    state.step = Math.min(r.trace.length - 1, state.step + 1);
    render();
  });
  bar.append(
    prev,
    next,
    el('span', { class: 'step-count' }, [
      state.step < 0 ? 'start' : `message ${state.step + 1} of ${r.trace.length}`,
    ]),
  );
  return bar;
}

function knowledgePanel(r: SearchResult, proto: Protocol): HTMLElement {
  const panel = el('div', { class: 'panel' });
  panel.append(
    el('h3', {}, [
      "Attacker's knowledge",
      el('span', { class: 'hint' }, ['each term earns its place by a rule']),
    ]),
  );

  // Facts the attacker holds after the currently-shown step (or the initial
  // knowledge before any message).
  const baseline = baseKnowledge(proto.names, proto.corrupt, proto.attackerTerms);
  const knownRaw: Fact[] = analyse(state.step < 0 ? baseline : r.trace[state.step].knownAfter);
  // What the attacker held one step earlier, so "new at this step" means it.
  // At step 0 that predecessor is the *initial* knowledge panel (names, public
  // keys, corrupt parties' keys) — not the empty set, which would highlight the
  // whole public baseline as freshly derived from message 1 and contradict the
  // panel's own "before any message" listing.
  const prevFacts: Fact[] =
    state.step < 0 ? [] : analyse(state.step === 0 ? baseline : r.trace[state.step - 1].knownAfter);
  const prevKnown = new Set(prevFacts.map((f) => canon(f.term)));

  const goalCanon = canon(r.goal);

  // Surface the interesting terms: the goal first, then freshly-derived and
  // intercepted terms, with the static public baseline (names/keys) sunk to the
  // bottom — otherwise the term that matters (the leaked secret) scrolls away.
  const rank = (f: Fact): number => {
    if (canon(f.term) === goalCanon) return 0;
    if (f.rule === 'PUB') return 5;
    if (f.rule === 'given') return 4;
    if (f.rule === 'intercept') return 3;
    return 2; //  DEC / SPLIT — the deductions
  };
  const known = knownRaw
    .map((f, i) => ({ f, i }))
    .sort((a, b) => rank(a.f) - rank(b.f) || a.i - b.i)
    .map((x) => x.f);
  // See the note on the trace list: `role="region"` here removed the list
  // semantics from every fact the attacker holds.
  const list = el('ul', {
    class: 'knowledge',
    tabindex: '0',
    'aria-label': 'Attacker knowledge set',
  });
  for (const f of known) {
    const fresh = state.step >= 0 && !prevKnown.has(canon(f.term));
    const isGoal = canon(f.term) === goalCanon;
    const li = el('li', { class: fresh ? 'fresh' : '' });
    li.append(
      el('span', { class: 'term' }, [pretty(f.term)]),
      el(
        'span',
        { class: `rule${isGoal ? ' goal-hit' : ''}`, 'data-rule': f.rule, title: RULE_TEXT[f.rule] },
        [isGoal ? 'GOAL · ' + f.rule : f.rule],
      ),
    );
    list.append(li);
  }
  panel.append(list);
  panel.append(
    el('p', { class: 'ind-note' }, [
      state.step < 0
        ? 'Before any message: starting facts for the selected preset, including names, public keys and any material assigned to the attacker.'
        : 'Highlighted terms are new at this step. Every non-initial term names the rule that derived it.',
    ]),
  );
  return panel;
}

// ---- library + scope ------------------------------------------------------

function linkOnlyBody(entry: LibEntry): HTMLElement {
  const box = el('div', {});
  box.append(
    el('h3', {}, [entry.label]),
    el('p', {}, [entry.link!.note]),
    el('p', {}, [el('a', { href: entry.link!.href }, ['Open the Kerberos lab →'])]),
  );
  return box;
}

function libraryCard(): HTMLElement {
  const card = el('section', { class: 'card', id: 'protocol-library' });
  card.append(
    el('p', { class: 'kicker' }, ['Protocol library']),
    el('h2', {}, ['Each protocol, its goal, its verdict']),
    el('p', {}, [
      'The library evaluates these presets when the page loads. The workbench runs separately after you press Run.',
    ]),
  );
  const grid = el('div', { class: 'library', id: 'library-grid' });
  card.append(grid);
  buildLibraryChips(grid);
  return card;
}

interface ChipDef {
  title: string;
  spec: string;
  protoId?: string;
  link?: string;
  blurb: string;
}

const CHIPS: ChipDef[] = [
  { title: 'Needham-Schroeder Public Key', spec: 'NSPK · 1978', protoId: 'ns-pk', blurb: 'Goal: attacker learns Nb while B believes it is talking to honest A. The headline.' },
  { title: 'Needham-Schroeder-Lowe', spec: 'Lowe fix · 1995', protoId: 'ns-lowe', blurb: 'The same search, one extra identity field in message 2.' },
  { title: 'Naive Diffie-Hellman', spec: 'unauthenticated', protoId: 'dh-naive', blurb: 'Goal: attacker learns the secret sent under the "shared" key.' },
  { title: 'Signed Diffie-Hellman', spec: 'signed shares · secrecy goal', protoId: 'dh-signed', blurb: 'The preset checks whether the modeled peer’s signature rule keeps the selected term secret.' },
  { title: 'Kerberos (toy)', spec: 'ticket handshake', link: SIBLING('kerberos'), blurb: 'The adjacent reflection attack is a hand-built panel in the Kerberos lab.' },
];

function buildLibraryChips(grid: HTMLElement): void {
  grid.innerHTML = '';
  for (const c of CHIPS) {
    const card = el('div', { class: 'lib-card' });
    card.append(el('h3', {}, [c.title]), el('p', { class: 'mono' }, [c.spec]));
    if (c.link) {
      card.append(el('a', { href: c.link, class: 'verdict-chip link' }, ['↗ see Kerberos lab']));
    } else {
      const r = runSearch(protocolById(c.protoId!));
      const outcome = searchOutcome(r);
      const style = outcome === 'witness' ? 'attack' : outcome === 'exhausted' ? 'secure' : '';
      const label = outcome === 'witness' ? '✗ attack found'
        : outcome === 'exhausted' ? '✓ No secrecy witness in this finite model' : 'Inconclusive — state cap reached';
      const chip = el('span', { class: `verdict-chip ${style}` }, [label]);
      card.append(chip);
    }
    card.append(el('p', {}, [c.blurb]));
    grid.append(card);
  }
}

// Library chips are static (computed once); this hook exists so a future
// interactive selection can re-highlight the active entry. [extension] point
function refreshLibraryChips(): void {
  /* no-op today; the chips are deterministic verdicts computed at build time */
}

function scopeCard(): HTMLElement {
  const card = el('section', { class: 'card', id: 'checker-scope', 'aria-labelledby': 'checker-scope-heading' });
  card.append(
    el('p', { class: 'kicker' }, ['Scope & honesty']),
    el('h2', { id: 'checker-scope-heading' }, ['Scope of the checker']),
    el('ul', { class: 'notes' }, [
      el('li', {}, [
        el('strong', {}, ['Symbolic and computational claims. ']),
        'This checker explores a fixed symbolic model. ',
        el('a', { href: 'https://tamarin-prover.com/manual/master/book/001_introduction.html' }, ['Tamarin']),
        ' can prove a stated property for unbounded sessions in a specified symbolic model when its proof search succeeds. ',
        el('a', { href: 'https://bblanche.gitlabpages.inria.fr/CryptoVerif/' }, ['CryptoVerif']),
        ' reasons in a computational model and can bound an adversary’s success probability under stated assumptions.',
      ]),
      el('li', {}, [
        el('strong', {}, ['Not a ProVerif/Tamarin clone. ']),
        'This is a hand-rolled, inspectable engine in the ProVerif/Tamarin lineage — not their input language or their unbounded verification.',
      ]),
      el('li', {}, [
        el('strong', {}, ['Bounded, and the bound is shown. ']),
        'The search uses a finite session model. Exhausting that model without a witness supports a model-scoped result. Reaching the state cap before exhaustion leaves the result inconclusive.',
      ]),
      el('li', {}, [
        el('strong', {}, ['One equation only. ']),
        'The single algebraic property modelled is g^ab = g^ba (a canonical unordered DH key). No XOR, no partial-DH unification, no equational theory beyond what these protocols need.',
      ]),
      el('li', {}, [
        el('strong', {}, ['Not a protocol-design tutorial. ']),
        'It shows how a flaw is discovered and closed, not how to design protocols from scratch.',
      ]),
    ]),
    el('div', { class: 'whatisnt' }, [
      'Not production tooling — a teaching demo. The engine and the attacks are real, but the model is a deliberate abstraction: it proves nothing about implementations, keys, or timing. See the perfect-cryptography note at the top.',
    ]),
  );
  return card;
}
