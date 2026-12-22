/**
 * Challenge game: play the network attacker against the lab's Needham-Schroeder preset, then repair
 * message 2 and let the lab's own search look for an attack.
 *
 * Every game draws new one-letter names for the three agents and new names for the two nonces. The
 * student writes messages with these names. The game translates them to the lab's own atoms (A, B, M,
 * Na, Nb) and judges them with the lab's own presets and rules: `produce`, `canSynth`, `closureSet`,
 * `unify` and `runSearch`. Nothing here changes how the lab's attacker or search works.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { baseKnowledge, canSynth, closureSet, produce, type Fact } from '../symbolic/intruder.ts';
import { needhamSchroeder, type Protocol } from '../symbolic/protocol.ts';
import { runSearch } from '../symbolic/search.ts';
import { canon, enc, name, nonce, pretty, priv, pub, sig, tuple, v, vName, type Term } from '../symbolic/terms.ts';
import { apply, emptySubst, unify, type Subst } from '../symbolic/unify.ts';

export type ProtocolExercise = 'lowe-attack' | 'lowe-repair';

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/**
 * Agent names are one capital letter. G, I, K, N and O are left out: they look like g^x, ?I, K(...) and nonces.
 * A, B and M are left out too: the checker above gives them fixed roles, so a game never swaps them.
 */
export const NAME_POOL = 'CDEFHJLPQRSTUVWXYZ';
export const MAX_DELIVERIES = 8;
export const MAX_DELIVERY_TEXT = 300;
export const MIN_FIELDS = 2;
export const MAX_FIELDS = 5;
export const MAX_FIELD_TEXT = 60;
/** Braces and brackets inside one message. */
export const MAX_DEPTH = 6;

/** The names that one game uses. */
export interface GameNames {
  readonly initiator: string;
  readonly responder: string;
  readonly attacker: string;
  readonly initiatorNonce: string;
  readonly responderNonce: string;
}

// ---- the lab's own atoms, read from its presets -------------------------------------------------

const VULNERABLE = needhamSchroeder(false);
const [LAB_INITIATOR, LAB_RESPONDER] = VULNERABLE.instances;

function firstNonce(term: Term): string | null {
  switch (term.t) {
    case 'nonce':
      return term.v;
    case 'pair':
      return firstNonce(term.l) ?? firstNonce(term.r);
    case 'enc':
      return firstNonce(term.m) ?? firstNonce(term.k);
    case 'sig':
      return firstNonce(term.m);
    default:
      return null;
  }
}

const firstSend = (steps: Protocol['instances'][number]['steps']): Term =>
  steps.find((step) => step.dir === 'send')!.msg;

/** The lab's names for the five atoms a game renames. */
export const LAB_NAMES: GameNames = {
  initiator: LAB_INITIATOR.actor,
  responder: LAB_RESPONDER.actor,
  attacker: VULNERABLE.attacker,
  initiatorNonce: firstNonce(firstSend(LAB_INITIATOR.steps))!,
  responderNonce: firstNonce(firstSend(LAB_RESPONDER.steps))!,
};

const ROLES = ['initiator', 'responder', 'attacker'] as const;
const NONCES = ['initiatorNonce', 'responderNonce'] as const;

function randomBytes(count: number): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(count));
}

/** Three different letters and two new nonce names. */
export function drawNames(random: (count: number) => Uint8Array = randomBytes): GameNames {
  const letters: string[] = [];
  while (letters.length < 3) {
    const [byte] = random(1);
    // 252 = 14 * 18: reject the top values so that every letter is equally likely.
    if (byte >= 252) continue;
    const letter = NAME_POOL[byte % NAME_POOL.length];
    if (!letters.includes(letter)) letters.push(letter);
  }
  const suffix = (): string => Array.from(random(2), (byte) => byte.toString(16).padStart(2, '0')).join('');
  return {
    initiator: letters[0],
    responder: letters[1],
    attacker: letters[2],
    initiatorNonce: `N${letters[0].toLowerCase()}_${suffix()}`,
    responderNonce: `N${letters[1].toLowerCase()}_${suffix()}`,
  };
}

/** Replace every name and nonce by the atom that `map` gives for it; holes stay. */
function renameAtoms(term: Term, map: ReadonlyMap<string, Term>): Term {
  switch (term.t) {
    case 'name':
    case 'nonce':
    case 'var':
      return map.get(canon(term)) ?? term;
    case 'pub':
      return pub(renameAtoms(term.of, map));
    case 'priv':
      return priv(renameAtoms(term.of, map));
    case 'pair':
      return { t: 'pair', l: renameAtoms(term.l, map), r: renameAtoms(term.r, map) };
    case 'enc':
      return enc(renameAtoms(term.m, map), renameAtoms(term.k, map));
    case 'sig':
      return sig(renameAtoms(term.m, map), renameAtoms(term.by, map));
    default:
      // dh and kdf do not occur in the Needham-Schroeder presets.
      return term;
  }
}

function atomMap(from: GameNames, to: GameNames): Map<string, Term> {
  const map = new Map<string, Term>();
  for (const role of ROLES) map.set(canon(name(from[role])), name(to[role]));
  for (const role of NONCES) map.set(canon(nonce(from[role])), nonce(to[role]));
  return map;
}

/** A term in the lab's atoms, written with this game's names. */
export function show(term: Term, names: GameNames): string {
  return pretty(renameAtoms(term, atomMap(LAB_NAMES, names)));
}

// ---- reading the student's messages ---------------------------------------------------------------

type Token = { readonly kind: 'punct' | 'ident'; readonly text: string };

function tokenize(text: string): Token[] {
  const tokens: Token[] = [];
  let index = 0;
  while (index < text.length) {
    const character = text[index];
    if (character === ' ' || character === '\t') {
      index += 1;
    } else if ('{}[],_?'.includes(character)) {
      tokens.push({ kind: 'punct', text: character });
      index += 1;
    } else if (/[A-Za-z]/.test(character)) {
      const match = /^[A-Za-z][A-Za-z0-9_]*/.exec(text.slice(index))!;
      tokens.push({ kind: 'ident', text: match[0] });
      index += match[0].length;
    } else if (character === '\n' || character === '\r') {
      throw new Error('a line break cannot appear in a message; write each message on one line');
    } else {
      // Name the whole character, also when it takes two UTF-16 units (an emoji, for example).
      throw new Error(`the character "${String.fromCodePoint(text.codePointAt(index)!)}" cannot appear in a message`);
    }
  }
  return tokens;
}

/** Which names, nonces and holes a message may use, as lab atoms. */
export interface Vocabulary {
  readonly names: ReadonlyMap<string, Term>;
  readonly nonces: ReadonlyMap<string, Term>;
  readonly holes: ReadonlyMap<string, Term>;
}

const HOLES: ReadonlyMap<string, Term> = new Map([
  ['na', v('na')],
  ['I', vName('I')],
]);

/** This game's names, read as the lab's atoms. With `holes`, ?na and ?I may appear too (message 2 only). */
export function vocabulary(names: GameNames, holes: boolean): Vocabulary {
  return {
    names: new Map(ROLES.map((role) => [names[role], name(LAB_NAMES[role])])),
    nonces: new Map(NONCES.map((role) => [names[role], nonce(LAB_NAMES[role])])),
    holes: holes ? HOLES : new Map(),
  };
}

/**
 * Parse the page's message notation into a lab term:
 * `{x, y}_pkT` encryption, `pkT` and `skT` keys, `[x]_skT` signature, `?na` and `?I` holes,
 * names and nonces. A list of two or more items is a tuple.
 */
export function parseMessage(text: string, words: Vocabulary): Term {
  const tokens = tokenize(text);
  let at = 0;
  const peek = (): Token | undefined => tokens[at];
  const isPunct = (symbol: string): boolean => peek()?.kind === 'punct' && peek()!.text === symbol;
  const expect = (symbol: string, after: string): void => {
    if (!isPunct(symbol)) throw new Error(`write "${symbol}" ${after}`);
    at += 1;
  };

  const hole = (): Term => {
    expect('?', 'before a hole');
    const token = peek();
    if (token?.kind !== 'ident') throw new Error('write a name after "?", such as ?na or ?I');
    at += 1;
    const found = words.holes.get(token.text);
    if (!found) {
      throw new Error(words.holes.size === 0
        ? `?${token.text} is a hole in a pattern; a message that the attacker sends is complete and has no holes`
        : `?${token.text} is not a hole of message 2; use ?na or ?I`);
    }
    return found;
  };

  const atom = (): Term => {
    const token = peek()!;
    at += 1;
    const word = token.text;
    const named = words.names.get(word) ?? words.nonces.get(word);
    if (named) return named;
    const key = /^(pk|sk)(.*)$/.exec(word);
    if (key) {
      const make = key[1] === 'pk' ? pub : priv;
      if (key[2] === '' && isPunct('?')) return make(hole());
      const owner = words.names.get(key[2]);
      if (owner) return make(owner);
    }
    throw new Error(`"${word}" is not a name, nonce or key of this game`);
  };

  const key = (): Term => {
    if (isPunct('?')) return hole();
    if (peek()?.kind !== 'ident') throw new Error('write a key after "}_", such as pkT');
    return atom();
  };

  const signer = (): Term => {
    const token = peek();
    if (token?.kind !== 'ident' || !token.text.startsWith('sk')) {
      throw new Error('write the private key of the signer after "]_", such as skT');
    }
    const made = atom();
    if (made.t !== 'priv') throw new Error('write the private key of the signer after "]_", such as skT');
    return made.of;
  };

  const item = (depth: number): Term => {
    if (depth > MAX_DEPTH) throw new Error(`a message may nest at most ${MAX_DEPTH} braces and brackets`);
    if (isPunct('{')) {
      at += 1;
      const body = list(depth + 1);
      expect('}', 'to close the encryption');
      expect('_', 'after "}", followed by a key such as pkT');
      return enc(body, key());
    }
    if (isPunct('[')) {
      at += 1;
      const body = list(depth + 1);
      expect(']', 'to close the signature');
      expect('_', 'after "]", followed by a private key such as skT');
      return sig(body, signer());
    }
    if (isPunct('?')) return hole();
    if (peek()?.kind === 'ident') return atom();
    const token = peek();
    throw new Error(token ? `"${token.text}" cannot start a message part` : 'the message ends too early');
  };

  const list = (depth: number): Term => {
    const items = [item(depth)];
    while (isPunct(',')) {
      at += 1;
      items.push(item(depth));
    }
    return items.length === 1 ? items[0] : tuple(...items);
  };

  if (tokens.length === 0) throw new Error('the message is empty');
  const term = list(0);
  if (at < tokens.length) throw new Error(`"${tokens[at].text}" is left over after the message`);
  return term;
}

// ---- exercise 1: the attacker's deliveries --------------------------------------------------------

/** One delivery, in the lab's atoms. */
export interface Delivery {
  readonly to: string;
  readonly message: Term;
}

export interface AttackAnswer {
  readonly texts: readonly string[];
  readonly deliveries: readonly Delivery[];
}

/** Characters as Python counts them: an emoji is one character, not two UTF-16 units. */
const characters = (text: string): number => Array.from(text).length;

/** Read `["T: {...}", ...]`. Every broken rule is an error, never a loss or a win. */
export function readDeliveries(raw: unknown, names: GameNames): AttackAnswer {
  if (!Array.isArray(raw)) {
    throw new Error('build_input(oracle) must return a list of deliveries (list[str]), for example ["T: {Nq_3f0a, Q}_pkT"].');
  }
  if (raw.length > MAX_DELIVERIES) throw new Error(`Return at most ${MAX_DELIVERIES} deliveries.`);
  const words = vocabulary(names, false);
  const receivers = new Map([[names.initiator, LAB_NAMES.initiator], [names.responder, LAB_NAMES.responder]]);
  const deliveries = raw.map((entry: unknown, index): Delivery => {
    const where = `Delivery ${index + 1}`;
    if (typeof entry !== 'string') {
      throw new Error(entry instanceof Uint8Array
        ? `${where} is bytes. Write each delivery as text (str), for example "${names.responder}: {...}_pk${names.responder}".`
        : `${where} must be text (str), such as "${names.responder}: {...}_pk${names.responder}".`);
    }
    if (characters(entry) > MAX_DELIVERY_TEXT) throw new Error(`${where} is longer than ${MAX_DELIVERY_TEXT} characters.`);
    const colon = entry.indexOf(':');
    // Spaces and tabs around the name are allowed, as between the parts of a message.
    const receiver = colon < 0 ? '' : entry.slice(0, colon).replace(/^[ \t]+|[ \t]+$/g, '');
    const to = receivers.get(receiver);
    if (!to) {
      throw new Error(`${where} must start with the agent who receives it and a colon: "${names.initiator}: ..." or "${names.responder}: ...".`);
    }
    try {
      return { to, message: parseMessage(entry.slice(colon + 1), words) };
    } catch (error) {
      throw new Error(`${where}: ${(error as Error).message}.`);
    }
  });
  return { texts: raw as string[], deliveries };
}

export type RefusalKind = 'finished' | 'unbuildable' | 'mismatch' | 'whole-term';

export interface Refusal {
  /** 1-based number of the refused delivery. */
  readonly delivery: number;
  readonly kind: RefusalKind;
  readonly receiver: string;
  readonly message: Term;
  /** The receiver's pattern at that point. */
  readonly expected?: Term;
  /** The first part that the attacker cannot build. */
  readonly missing?: Term;
}

export interface WireStep {
  readonly from: string;
  readonly to: string;
  readonly message: Term;
}

export interface Replay {
  readonly legal: boolean;
  readonly refusal?: Refusal;
  /** The attacker can build the preset's goal term at the end. */
  readonly secret: boolean;
  /** The preset's guard holds: the responder bound its peer to an honest name. */
  readonly deceived: boolean;
  readonly reached: boolean;
  readonly wire: readonly WireStep[];
  readonly responderPeer?: Term;
}

/** The first part of `term` that the attacker cannot build, following `canSynth` down the term. */
export function missingPart(term: Term, closure: Set<string>, held: Term[]): Term | undefined {
  if (canSynth(term, closure, held)) return undefined;
  switch (term.t) {
    case 'enc':
      return canSynth(term.k, closure, held) ? missingPart(term.m, closure, held) ?? term : missingPart(term.k, closure, held) ?? term.k;
    case 'pair':
      return missingPart(term.l, closure, held) ?? missingPart(term.r, closure, held) ?? term;
    case 'sig':
      return closure.has(canon(priv(term.by))) ? missingPart(term.m, closure, held) ?? term : priv(term.by);
    case 'dh':
      return missingPart(term.x, closure, held) ?? term;
    default:
      return term;
  }
}

/**
 * Play the deliveries against one preset. Every honest send happens as soon as it is enabled; sends only
 * add to what the attacker knows, so this order loses no attack. A delivery is legal when the lab's own
 * `produce` offers exactly this message for the receiver's next step, as the lab's search does.
 */
export function replay(proto: Protocol, deliveries: readonly Delivery[]): Replay {
  const known: Fact[] = baseKnowledge(proto.names, proto.corrupt, proto.attackerTerms ?? []);
  const progress = proto.instances.map(() => 0);
  const subst: Subst[] = proto.instances.map(() => emptySubst());
  const wire: WireStep[] = [];

  const sendAll = (i: number): void => {
    const steps = proto.instances[i].steps;
    while (progress[i] < steps.length && steps[progress[i]].dir === 'send') {
      const message = apply(steps[progress[i]].msg, subst[i]);
      known.push({ term: message, rule: 'intercept', from: [] });
      wire.push({ from: proto.instances[i].actor, to: proto.attacker, message });
      progress[i] += 1;
    }
  };
  proto.instances.forEach((_, i) => sendAll(i));

  let refusal: Refusal | undefined;
  for (const [index, { to, message }] of deliveries.entries()) {
    const i = proto.instances.findIndex((instance) => instance.actor === to);
    const steps = proto.instances[i].steps;
    const base = { delivery: index + 1, receiver: to, message };
    if (progress[i] >= steps.length) {
      refusal = { ...base, kind: 'finished' };
      break;
    }
    const pattern = apply(steps[progress[i]].msg, subst[i]);
    const closure = closureSet(known);
    const held = known.map((fact) => fact.term);
    if (!canSynth(message, closure, held)) {
      refusal = { ...base, kind: 'unbuildable', missing: missingPart(message, closure, held) };
      break;
    }
    if (!unify(pattern, message, subst[i])) {
      refusal = { ...base, kind: 'mismatch', expected: pattern };
      break;
    }
    const move = produce(pattern, subst[i], known).find((s) => canon(apply(steps[progress[i]].msg, s)) === canon(message));
    if (!move) {
      refusal = { ...base, kind: 'whole-term', expected: pattern };
      break;
    }
    subst[i] = move;
    progress[i] += 1;
    wire.push({ from: proto.attacker, to, message });
    sendAll(i);
  }

  const secret = canSynth(proto.goal, closureSet(known), known.map((fact) => fact.term));
  // The preset's own guard, read as the lab's search reads it.
  const guard = proto.guard!;
  const peer = subst[guard.instance].get(guard.varName);
  const deceived = !!peer && peer.t === 'name' && guard.honest.includes(peer.v);
  const legal = refusal === undefined;
  return { legal, refusal, secret, deceived, reached: legal && secret && deceived, wire, responderPeer: peer };
}

export interface AttackEvaluation {
  /** Every delivery is a move that the lab's attacker can make. */
  readonly legal: boolean;
  /** At the end the attacker knows the responder's nonce. */
  readonly secret: boolean;
  /** The responder believes that its partner is honest. */
  readonly deceived: boolean;
  /** The same deliveries do not reach the goal on Lowe's repaired preset. */
  readonly repairedRefuses: boolean;
  readonly won: boolean;
  readonly vulnerable: Replay;
  readonly repaired: Replay;
}

export function evaluateAttack(
  deliveries: readonly Delivery[],
  repairedPreset: Protocol = needhamSchroeder(true),
): AttackEvaluation {
  const vulnerable = replay(VULNERABLE, deliveries);
  const repaired = replay(repairedPreset, deliveries);
  const legal = vulnerable.legal;
  const secret = vulnerable.secret;
  const deceived = vulnerable.deceived;
  const repairedRefuses = !repaired.reached;
  return {
    legal,
    secret,
    deceived,
    repairedRefuses,
    won: legal && secret && deceived && repairedRefuses,
    vulnerable,
    repaired,
  };
}

function refusalText(refusal: Refusal, names: GameNames): string {
  const say = (term: Term): string => show(term, names);
  const who = show(name(refusal.receiver), names);
  const head = `Delivery ${refusal.delivery} gives ${who} the message ${say(refusal.message)}.`;
  switch (refusal.kind) {
    case 'finished':
      return `${head} ${who} has already finished its run and receives nothing more.`;
    case 'unbuildable':
      return `${head} The attacker cannot build it from what it holds at this point: it cannot get ${say(refusal.missing!)}. It can split pairs, open messages for its own key, encrypt with any public key and forward whole messages it has seen.`;
    case 'mismatch':
      return `${head} ${who} expects a message of the form ${say(refusal.expected!)}, so it refuses this one.`;
    case 'whole-term':
      return `${head} In this checker the attacker fills each hole of ${say(refusal.expected!)} with one whole term that it already holds, such as a name, a nonce or a message that it has seen. It does not put a list or a newly built message into one hole.`;
  }
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainAttack(result: AttackEvaluation, names: GameNames): { readonly title: string; readonly detail: string } {
  const { attacker, responder, responderNonce } = names;
  const refusal = result.vulnerable.refusal;
  if (result.won) {
    const fixed = result.repaired.refusal;
    const repairedSays = fixed
      ? `Lowe's repaired protocol refuses the same deliveries: ${refusalText(fixed, names)}`
      : `On Lowe's repaired protocol the same deliveries do not give ${attacker} the nonce.`;
    return {
      title: 'Secret leaked through a relay',
      detail: `${attacker} learned ${responderNonce}, and ${responder} believes it is talking to ${show(result.vulnerable.responderPeer!, names)}. No encryption was broken. ${repairedSays}`,
    };
  }
  if (refusal) {
    const titles: Record<RefusalKind, string> = {
      finished: 'This agent has finished its run',
      unbuildable: 'The attacker cannot build this message',
      mismatch: 'The receiver refused this message',
      'whole-term': 'A hole takes one whole term',
    };
    return { title: titles[refusal.kind], detail: refusalText(refusal, names) };
  }
  if (!result.secret) {
    return {
      title: 'The attacker does not know the secret',
      detail: `No delivery was refused, but at the end ${attacker} still cannot get ${responderNonce}. A message encrypted for an honest agent can be opened only by that agent. Which honest agent could open ${responder}'s answer and then send its contents to ${attacker}?`,
    };
  }
  if (!result.deceived) {
    const peer = result.vulnerable.responderPeer;
    return {
      title: 'The responder knew it was talking to the attacker',
      detail: `${attacker} learned ${responderNonce}, but ${responder} ran this session with ${peer ? show(peer, names) : 'nobody'}. A secret that ${responder} gives to the partner it chose is not a leak. ${responder} must believe that it is talking to an honest agent.`,
    };
  }
  return {
    title: 'The repaired protocol leaked too',
    detail: 'These deliveries also reach the goal on the repaired protocol, so they do not show the flaw that the repair removes.',
  };
}

// ---- exercise 2: repair message 2 -----------------------------------------------------------------

export interface RepairAnswer {
  readonly texts: readonly string[];
  /** The fields of message 2 as the responder writes them, in the lab's atoms. */
  readonly fields: readonly Term[];
}

/** Atoms the responder may put into message 2: what it received, what it knows about itself. */
function plainResponderField(term: Term): boolean {
  const own = canon(name(LAB_NAMES.responder));
  const allowed = [canon(v('na')), canon(vName('I')), own, canon(nonce(LAB_NAMES.responderNonce))];
  if (allowed.includes(canon(term))) return true;
  return term.t === 'pub' && [own, canon(vName('I'))].includes(canon(term.of));
}

function checkField(term: Term, names: GameNames): void {
  const own = name(LAB_NAMES.responder);
  if (term.t === 'sig') {
    if (canon(term.by) !== canon(own)) {
      throw new Error(`the responder can sign only with its own key, sk${names.responder}`);
    }
    if (!plainResponderField(term.m)) {
      throw new Error('sign one plain field: ?na, ?I, a name, a nonce or a public key');
    }
    return;
  }
  if (plainResponderField(term)) return;
  if (term.t === 'pair') throw new Error('write one field per list item');
  if (term.t === 'enc') throw new Error('message 2 is already encrypted for ?I; a field cannot be another encryption');
  if (term.t === 'priv') throw new Error('an agent never sends a private key');
  if (term.t === 'nonce') {
    throw new Error(`the responder does not know ${show(term, names)} by that name; it knows the nonce it received as ?na`);
  }
  throw new Error(`the responder can name only itself (${names.responder}) or the partner named in the first message (?I)`);
}

/** Read the fields of a repaired message 2. Every broken rule is an error, never a loss or a win. */
export function readFields(raw: unknown, names: GameNames): RepairAnswer {
  const example = `["?na", "${names.responderNonce}", "..."]`;
  if (!Array.isArray(raw)) {
    throw new Error(`build_input(oracle) must return the fields of message 2 as a list of texts (list[str]), for example ${example}.`);
  }
  if (raw.length < MIN_FIELDS || raw.length > MAX_FIELDS) {
    throw new Error(`Return from ${MIN_FIELDS} to ${MAX_FIELDS} fields: ?na, ${names.responderNonce} and at most ${MAX_FIELDS - MIN_FIELDS} added fields.`);
  }
  const words = vocabulary(names, true);
  const fields = raw.map((entry: unknown, index): Term => {
    const where = `Field ${index + 1}`;
    if (typeof entry !== 'string') {
      throw new Error(entry instanceof Uint8Array
        ? `${where} is bytes. Write each field as text (str), such as "?na".`
        : `${where} must be text (str), such as "?na".`);
    }
    if (characters(entry) > MAX_FIELD_TEXT) throw new Error(`${where} is longer than ${MAX_FIELD_TEXT} characters.`);
    try {
      const term = parseMessage(entry, words);
      checkField(term, names);
      return term;
    } catch (error) {
      throw new Error(`${where} ("${entry}"): ${(error as Error).message}.`);
    }
  });
  const keep = [v('na'), nonce(LAB_NAMES.responderNonce)];
  if (keep.some((term, index) => canon(term) !== canon(fields[index]))) {
    throw new Error(`Keep the two fields of message 2 first, in this order: ?na, ${names.responderNonce}. Add your fields after them.`);
  }
  return { texts: raw as string[], fields };
}

/**
 * The lab's vulnerable preset with message 2 replaced. The responder sends `{fields}_pk?I`; the initiator
 * checks the same fields seen from its own side: the nonce it sent, its own name, the peer it chose and a
 * hole for the responder's nonce. The fields ?na, Nb, B give exactly the lab's Needham-Schroeder-Lowe preset.
 */
export function repairedProtocol(fields: readonly Term[]): Protocol {
  const [initiator, responder] = VULNERABLE.instances;
  const replyAt = responder.steps.findIndex((step) => step.dir === 'send');
  const checkAt = initiator.steps.findIndex((step) => step.dir === 'recv');
  const reply = responder.steps[replyAt].msg;
  const check = initiator.steps[checkAt].msg;
  if (reply.t !== 'enc' || check.t !== 'enc' || check.m.t !== 'pair' || check.m.r.t !== 'var') {
    throw new Error('the Needham-Schroeder preset has changed shape');
  }
  const initiatorView = new Map<string, Term>([
    [canon(v('na')), nonce(LAB_NAMES.initiatorNonce)],
    [canon(vName('I')), name(initiator.actor)],
    [canon(name(responder.actor)), name(initiator.peer!)],
    [canon(nonce(LAB_NAMES.responderNonce)), check.m.r],
  ]);
  const body = (terms: readonly Term[]): Term => (terms.length === 1 ? terms[0] : tuple(...terms));
  const sent = enc(body(fields), reply.k);
  const checked = enc(body(fields.map((field) => renameAtoms(field, initiatorView))), check.k);
  const swap = (instance: Protocol['instances'][number], at: number, msg: Term) => ({
    ...instance,
    steps: instance.steps.map((step, index) => (index === at ? { ...step, msg } : step)),
  });
  return {
    ...VULNERABLE,
    id: 'student-repair',
    title: 'Needham-Schroeder with your message 2',
    instances: [swap(initiator, checkAt, checked), swap(responder, replyAt, sent)],
  };
}

export interface RepairSearch {
  readonly found: boolean;
  readonly boundHit: boolean;
  readonly statesExplored: number;
  readonly bound: number;
  /** The witness trace in the lab's atoms, when there is one. */
  readonly trace: readonly WireStep[];
}

/**
 * Renaming the atoms does not change what the search can find, so one search answers every game that
 * returns the same message 2. The cache keeps the page fast when a batch plays the same answer again.
 */
const searches = new Map<string, RepairSearch>();
const SEARCH_CACHE = 64;

export function searchRepair(fields: readonly Term[], bound?: number): RepairSearch {
  const proto = repairedProtocol(fields);
  const cap = bound ?? proto.bound;
  const key = `${cap}#${fields.map(canon).join('|')}`;
  const cached = searches.get(key);
  if (cached) return cached;
  const result = runSearch({ ...proto, bound: cap });
  const summary: RepairSearch = {
    found: result.found,
    boundHit: result.boundHit,
    statesExplored: result.statesExplored,
    bound: result.bound,
    trace: result.trace.map((step) => ({ from: step.from, to: step.to, message: step.msg })),
  };
  if (searches.size >= SEARCH_CACHE) searches.clear();
  searches.set(key, summary);
  return summary;
}

export interface RepairEvaluation {
  /** The lab's search found no trace that reaches the goal. */
  readonly noWitness: boolean;
  /** The search emptied its frontier before the state cap. */
  readonly exhausted: boolean;
  readonly won: boolean;
  readonly search: RepairSearch;
}

export function evaluateRepair(fields: readonly Term[], bound?: number): RepairEvaluation {
  const search = searchRepair(fields, bound);
  const noWitness = !search.found;
  const exhausted = !search.boundHit;
  return { noWitness, exhausted, won: noWitness && exhausted, search };
}

const wireLine = (step: WireStep, names: GameNames): string =>
  `${show(name(step.from), names)} → ${show(name(step.to), names)} : ${show(step.message, names)}`;

/** The repaired message 2 as the responder sends it, in this game's names. */
export function messageTwo(fields: readonly Term[], names: GameNames): string {
  return show(enc(fields.length === 1 ? fields[0] : tuple(...fields), pub(vName('I'))), names);
}

export function explainRepairOutcome(
  result: RepairEvaluation,
  fields: readonly Term[],
  names: GameNames,
): { readonly title: string; readonly detail: string } {
  const { attacker, responder, responderNonce } = names;
  const states = result.search.statesExplored.toLocaleString('en-US');
  if (result.won) {
    return {
      title: 'No attack within the state cap',
      detail: `With message 2 = ${messageTwo(fields, names)}, the lab's search expanded ${states} states and emptied its frontier. In none of them does ${attacker} learn ${responderNonce} while ${responder} believes it is talking to an honest agent. This holds for this model with one run of each role. It is not a proof for any number of runs.`,
    };
  }
  if (!result.noWitness) {
    return {
      title: 'The checker still finds an attack',
      detail: `With message 2 = ${messageTwo(fields, names)}, the search found this trace: ${result.search.trace.map((step) => wireLine(step, names)).join('; ')}.`,
    };
  }
  return {
    title: 'The search stopped at its state cap',
    detail: `The search expanded ${result.search.bound.toLocaleString('en-US')} states and work remained. An unfinished search shows no attack, but it does not show that none exists, so it does not count as a repair.`,
  };
}

// ---- the game ---------------------------------------------------------------------------------------

const script = (instance: Protocol['instances'][number], names: GameNames): string[] =>
  instance.steps.map((step) => `${step.dir === 'send' ? 'send' : 'receive'} ${show(step.msg, names)}`);

/** What `oracle.info()` returns: public facts about this game's protocol run and nothing secret. */
export function gameInfo(names: GameNames): WireValue {
  const known = baseKnowledge(VULNERABLE.names, VULNERABLE.corrupt, VULNERABLE.attackerTerms ?? []);
  return {
    initiator: names.initiator,
    responder: names.responder,
    attacker: names.attacker,
    initiator_nonce: names.initiatorNonce,
    responder_nonce: names.responderNonce,
    initiator_script: script(LAB_INITIATOR, names),
    responder_script: script(LAB_RESPONDER, names),
    attacker_knows: known.map((fact) => show(fact.term, names)),
    goal: `${names.attacker} learns ${names.responderNonce} while ${names.responder} believes it is talking to an honest agent (${names.initiator} or ${names.responder}), not to ${names.attacker}.`,
    message_2_fields: ['?na', names.responderNonce],
  };
}

export interface ProtocolChallengeOptions {
  /** Fixed names for tests. Real games always draw new ones. */
  readonly names?: GameNames;
  /** Exercise 1: a different repaired preset, so that a test can switch that condition off. */
  readonly repairedPreset?: Protocol;
  /** Exercise 2: a smaller state cap, so that a test can reach it. */
  readonly bound?: number;
}

type Answer = AttackAnswer | RepairAnswer;

/** One fresh game for the browser Challenge. */
export function createProtocolChallenge(
  exercise: ProtocolExercise,
  options: ProtocolChallengeOptions = {},
): StudentGame<Answer> {
  const names = options.names ?? drawNames();
  const info = gameInfo(names);
  return createBudgetedGame<Answer>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
    },
    parseResult: (raw: unknown): Answer =>
      exercise === 'lowe-attack' ? readDeliveries(raw, names) : readFields(raw, names),
    judge(answer: Answer): KitJudgement {
      if ('deliveries' in answer) {
        const result = evaluateAttack(answer.deliveries, options.repairedPreset);
        return {
          won: result.won,
          ...explainAttack(result, names),
          record: {
            exercise,
            names: { ...names },
            returned: [...answer.texts],
            every_delivery_legal: result.legal,
            refused_delivery: result.vulnerable.refusal?.delivery ?? null,
            attacker_knows_secret: result.secret,
            responder_deceived: result.deceived,
            repaired_protocol_refuses: result.repairedRefuses,
            trace: result.vulnerable.wire.map((step) => wireLine(step, names)),
          },
        };
      }
      const result = evaluateRepair(answer.fields, options.bound);
      return {
        won: result.won,
        ...explainRepairOutcome(result, answer.fields, names),
        record: {
          exercise,
          names: { ...names },
          returned: [...answer.texts],
          message_2: messageTwo(answer.fields, names),
          attack_found: result.search.found,
          frontier_emptied: result.exhausted,
          states_expanded: result.search.statesExplored,
          state_cap: result.search.bound,
          witness: result.search.trace.map((step) => wireLine(step, names)),
        },
      };
    },
  });
}
