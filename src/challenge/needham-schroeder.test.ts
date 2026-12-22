import { describe, expect, it } from 'vitest';

import fixtureFile from '../../python/fixtures/needham-schroeder.json';

import { needhamSchroeder } from '../symbolic/protocol.ts';
import { canon, pretty, type Term } from '../symbolic/terms.ts';
import {
  INFO_LIMIT,
  LAB_NAMES,
  MAX_DELIVERIES,
  MAX_DELIVERY_TEXT,
  MAX_DEPTH,
  MAX_FIELDS,
  MAX_FIELD_TEXT,
  MIN_FIELDS,
  NAME_POOL,
  createProtocolChallenge,
  drawNames,
  evaluateAttack,
  evaluateRepair,
  explainAttack,
  explainRepairOutcome,
  parseMessage,
  readDeliveries,
  readFields,
  repairedProtocol,
  searchRepair,
  vocabulary,
  type GameNames,
  type ProtocolExercise,
} from './needham-schroeder.ts';

/** Hand-derived from Paulson's Isabelle theories and Tamarin's examples; see "source" in the file. */
const fixture = fixtureFile as unknown as {
  parse: { text: string; tree: unknown }[];
  lowe_attack: Case & { wire: string[]; repaired_refuses_delivery: number };
  open_session: Case;
  no_relay: Case;
  repaired_message_2: { responder_sends: string; initiator_expects: string };
  repairs: { fields: string[]; attack: boolean }[];
};
type Case = { deliveries: string[]; legal: boolean; secret: boolean; deceived: boolean; responder_peer?: string };

const NAMES: GameNames = { initiator: 'Q', responder: 'T', attacker: 'X', initiatorNonce: 'Nq_3f0a', responderNonce: 'Nt_91c2' };

/** The same nested-list form as the fixture: ["enc", body, key], ["var", "I", "name"], ... */
function tree(term: Term): unknown {
  switch (term.t) {
    case 'name':
    case 'nonce':
      return [term.t, term.v];
    case 'var':
      return term.sort ? ['var', term.v, term.sort] : ['var', term.v];
    case 'pub':
    case 'priv':
      return [term.t, tree(term.of)];
    case 'pair':
      return ['pair', tree(term.l), tree(term.r)];
    case 'enc':
      return ['enc', tree(term.m), tree(term.k)];
    case 'sig':
      return ['sig', tree(term.m), tree(term.by)];
    default:
      return [term.t];
  }
}

const enc = (fields: string[], agent: string): string => `{${fields.join(', ')}}_pk${agent}`;
/** Lowe's relay, written with any game's names. */
const relay = (n: GameNames): string[] => [
  `${n.responder}: ${enc([n.initiatorNonce, n.initiator], n.responder)}`,
  `${n.initiator}: ${enc([n.initiatorNonce, n.responderNonce], n.initiator)}`,
];
/** The control: the attacker opens its own session with the responder. */
const openSession = (n: GameNames): string[] => [
  `${n.responder}: ${enc([n.initiatorNonce, n.attacker], n.responder)}`,
  `${n.initiator}: ${enc([n.initiatorNonce, n.responderNonce], n.initiator)}`,
];

const attack = (answer: string[], n: GameNames = NAMES) => evaluateAttack(readDeliveries(answer, n).deliveries);
const fields = (answer: string[], n: GameNames = NAMES) => readFields(answer, n).fields;
const info = async (exercise: ProtocolExercise, names = NAMES) =>
  (await createProtocolChallenge(exercise, { names }).oracles.info(null)) as Record<string, unknown>;
const finish = async (exercise: ProtocolExercise, answer: unknown, options = {}) => {
  const game = createProtocolChallenge(exercise, { names: NAMES, ...options });
  return game.finish(game.parseResult(answer));
};

/** The repair exercise runs the lab's full search, which takes up to a second on a busy machine. */
describe('Needham-Schroeder Challenge', { timeout: 60_000 }, () => {
  it('pins the free info calls, the limits and what info() discloses', async () => {
    expect([INFO_LIMIT, MAX_DELIVERIES, MAX_DELIVERY_TEXT, MIN_FIELDS, MAX_FIELDS, MAX_FIELD_TEXT, MAX_DEPTH])
      .toEqual([8, 8, 300, 2, 5, 60, 6]);
    expect(NAME_POOL).toBe('CDEFHJLPQRSTUVWXYZ');
    expect(LAB_NAMES).toEqual({ initiator: 'A', responder: 'B', attacker: 'M', initiatorNonce: 'Na', responderNonce: 'Nb' });
    const given = await info('lowe-attack');
    expect(given).toEqual({
      initiator: 'Q',
      responder: 'T',
      attacker: 'X',
      initiator_nonce: 'Nq_3f0a',
      responder_nonce: 'Nt_91c2',
      initiator_script: ['send {Nq_3f0a, Q}_pkX', 'receive {Nq_3f0a, ?nb}_pkQ', 'send {?nb}_pkX'],
      responder_script: ['receive {?na, ?I}_pkT', 'send {?na, Nt_91c2}_pk?I', 'receive {Nt_91c2}_pkT'],
      attacker_knows: ['Q', 'pkQ', 'T', 'pkT', 'X', 'pkX', 'skX'],
      goal: 'X learns Nt_91c2 while T believes it is talking to an honest agent (Q or T), not to X.',
      message_2_fields: ['?na', 'Nt_91c2'],
    });
    expect(await info('lowe-repair')).toEqual(given);
    expect(JSON.stringify(given)).not.toMatch(/sk[QT]/);
  });

  it('reads the page notation as the fixture writes it', () => {
    const words = vocabulary(LAB_NAMES, true);
    for (const { text, tree: expected } of fixture.parse) {
      expect(tree(parseMessage(text, words)), text).toEqual(expected);
      expect(pretty(parseMessage(text, words)).replace(/\s/g, '')).toBe(text.replace(/\s/g, ''));
    }
  });

  it('judges the published attack, the controls and the published repairs as the fixture requires', () => {
    const lowe = attack(fixture.lowe_attack.deliveries, LAB_NAMES);
    expect(lowe.vulnerable.wire.map((step) => `${step.from} -> ${step.to} : ${pretty(step.message)}`))
      .toEqual(fixture.lowe_attack.wire);
    expect(lowe.repaired.refusal?.delivery).toBe(fixture.lowe_attack.repaired_refuses_delivery);
    for (const known of [fixture.lowe_attack, fixture.open_session, fixture.no_relay]) {
      const result = attack(known.deliveries, LAB_NAMES);
      expect({ legal: result.legal, secret: result.secret, deceived: result.deceived }).toEqual(
        { legal: known.legal, secret: known.secret, deceived: known.deceived },
      );
      if (known.responder_peer) expect(pretty(result.vulnerable.responderPeer!)).toBe(known.responder_peer);
    }
    expect(lowe.won).toBe(true);

    const [initiator, responder] = repairedProtocol(fields(['?na', 'Nb', 'B'], LAB_NAMES)).instances;
    expect(pretty(responder.steps[1].msg)).toBe(fixture.repaired_message_2.responder_sends);
    expect(pretty(initiator.steps[1].msg)).toBe(fixture.repaired_message_2.initiator_expects);
    for (const repair of fixture.repairs) {
      expect(evaluateRepair(fields(repair.fields, LAB_NAMES)).search.found, repair.fields.join(' ')).toBe(repair.attack);
    }
  });

  it('builds exactly the lab\'s repaired preset from Lowe\'s field', () => {
    const built = repairedProtocol(fields(['?na', 'Nt_91c2', 'T']));
    const lowe = needhamSchroeder(true);
    expect(built.instances.map((i) => i.steps.map((s) => `${s.dir} ${canon(s.msg)}`)))
      .toEqual(lowe.instances.map((i) => i.steps.map((s) => `${s.dir} ${canon(s.msg)}`)));
    expect([built.goal, built.guard, built.bound, built.corrupt]).toEqual([lowe.goal, lowe.guard, lowe.bound, lowe.corrupt]);
    // The initiator reads every other field from its own side.
    const checks = (added: string) =>
      pretty(repairedProtocol(fields(['?na', 'Nb', added], LAB_NAMES)).instances[0].steps[1].msg);
    expect(['?I', '?na', 'Nb', 'pkB', '[?I]_skB'].map(checks))
      .toEqual(['{Na, ?nb, A}_pkA', '{Na, ?nb, Na}_pkA', '{Na, ?nb, ?nb}_pkA', '{Na, ?nb, pkM}_pkA', '{Na, ?nb, [A]_skM}_pkA']);
    const vulnerable = needhamSchroeder(false);
    const unchanged = repairedProtocol(fields(['?na', 'Nt_91c2']));
    expect(unchanged.instances.map((i) => i.steps.map((s) => canon(s.msg))))
      .toEqual(vulnerable.instances.map((i) => i.steps.map((s) => canon(s.msg))));
  });

  it('is won by the relay and by Lowe\'s field in fresh games, and never by the controls', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const attackGame = createProtocolChallenge('lowe-attack');
      const n = await namesOf(attackGame);
      expect(await attackGame.finish(attackGame.parseResult(relay(n)))).toMatchObject({ won: true, title: 'Secret leaked through a relay' });
      const control = createProtocolChallenge('lowe-attack');
      const c = await namesOf(control);
      expect(await control.finish(control.parseResult(openSession(c))))
        .toMatchObject({ won: false, title: 'The responder knew it was talking to the attacker' });

      const repairGame = createProtocolChallenge('lowe-repair');
      const r = await namesOf(repairGame);
      expect(await repairGame.finish(repairGame.parseResult(['?na', r.responderNonce, r.responder])))
        .toMatchObject({ won: true, title: 'No attack within the state cap' });
      const wrong = createProtocolChallenge('lowe-repair');
      const w = await namesOf(wrong);
      expect(await wrong.finish(wrong.parseResult(['?na', w.responderNonce, '?I'])))
        .toMatchObject({ won: false, title: 'The checker still finds an attack' });
    }
  });

  it('draws new names and nonces for every game', async () => {
    const seen = new Set<string>();
    for (let game = 0; game < 40; game += 1) {
      const n = drawNames();
      expect(new Set([n.initiator, n.responder, n.attacker]).size).toBe(3);
      for (const letter of [n.initiator, n.responder, n.attacker]) expect(NAME_POOL).toContain(letter);
      expect(n.initiatorNonce).toMatch(new RegExp(`^N${n.initiator.toLowerCase()}_[0-9a-f]{4}$`));
      expect(n.responderNonce).toMatch(new RegExp(`^N${n.responder.toLowerCase()}_[0-9a-f]{4}$`));
      seen.add(JSON.stringify(n));
    }
    expect(seen.size).toBe(40);
    const letters = [...seen].map((text) => (JSON.parse(text) as GameNames).initiator);
    expect(new Set(letters).size).toBeGreaterThan(5);
    const games = [createProtocolChallenge('lowe-attack'), createProtocolChallenge('lowe-attack')];
    const [first, second] = await Promise.all(games.map(namesOf));
    expect(first).not.toEqual(second);
    // Bytes from 252 up are skipped, so that every letter is equally likely.
    const bytes = [253, 0, 0, 1, 2, 0xab, 0xcd, 0x01, 0x02];
    expect(drawNames((count) => Uint8Array.from(bytes.splice(0, count)))).toEqual({
      initiator: 'C', responder: 'D', attacker: 'E', initiatorNonce: 'Nc_abcd', responderNonce: 'Nd_0102',
    });
    // The page's own letters A, B and M never appear, so a game never gives them another role.
    for (const letter of 'ABMGIKNO') expect(NAME_POOL).not.toContain(letter);
    // An answer written for one game names atoms that the next game does not have.
    const other: GameNames = { ...NAMES, initiatorNonce: 'Nq_0000' };
    expect(() => readDeliveries(relay(NAMES), other)).toThrow(/"Nq_3f0a" is not a name, nonce or key/);
  });

  it('needs a legal relay, the secret, a deceived responder and a refusal by the repaired protocol, each on its own', () => {
    const conditions = (answer: string[], repaired = needhamSchroeder(true)) => {
      const r = evaluateAttack(readDeliveries(answer, NAMES).deliveries, repaired);
      return { legal: r.legal, secret: r.secret, deceived: r.deceived, repairedRefuses: r.repairedRefuses, won: r.won };
    };
    const all = { legal: true, secret: true, deceived: true, repairedRefuses: true, won: true };
    const [first, second] = relay(NAMES);
    expect(conditions([first, second])).toEqual(all);
    expect(conditions([first, second, second])).toEqual({ ...all, legal: false, won: false });
    expect(conditions([first])).toEqual({ ...all, secret: false, won: false });
    expect(conditions([])).toEqual({ ...all, secret: false, deceived: false, won: false });
    expect(conditions(openSession(NAMES))).toEqual({ ...all, deceived: false, won: false });
    expect(conditions([first, second], needhamSchroeder(false))).toEqual({ ...all, repairedRefuses: false, won: false });
    // A replay that breaks a rule does not reach the goal, even when the attacker then knows the nonce.
    expect(conditions([first, second, second], needhamSchroeder(false))).toEqual({ ...all, legal: false, won: false });
  });

  it('accepts a delivery only when the lab\'s attacker can make that move', () => {
    const kind = (answer: string[]) => attack(answer).vulnerable.refusal?.kind;
    const [first, second] = relay(NAMES);
    expect(kind([first, second])).toBeUndefined();
    expect(kind([first, second, second])).toBe('finished');
    expect(kind(['Q: {Nq_3f0a, Nt_91c2}_pkQ'])).toBe('unbuildable');
    expect(attack(['Q: {Nq_3f0a, Nt_91c2}_pkQ']).vulnerable.refusal?.missing).toEqual({ t: 'nonce', v: 'Nb' });
    expect(kind(['T: {Nq_3f0a, Q}_pkX'])).toBe('mismatch');
    expect(kind(['T: {Q, T, Q}_pkT'])).toBe('whole-term');
    // A message that the attacker could build, but does not hold, does not fill a hole either.
    expect(kind(['T: {{Q}_pkT, Q}_pkT'])).toBe('whole-term');
    // The honest sends happen first: the attacker already holds the initiator's opening message.
    expect(attack([first]).vulnerable.wire.map((step) => pretty(step.message))).toEqual(['{Na, A}_pkM', '{Na, A}_pkB', '{Na, Nb}_pkA']);
  });

  it('needs a finished search without a witness, each on its own', () => {
    const conditions = (answer: string[], bound?: number) => {
      const r = evaluateRepair(fields(answer), bound);
      return { noWitness: r.noWitness, exhausted: r.exhausted, won: r.won };
    };
    expect(conditions(['?na', 'Nt_91c2', 'T'])).toEqual({ noWitness: true, exhausted: true, won: true });
    expect(conditions(['?na', 'Nt_91c2', '?I'])).toEqual({ noWitness: false, exhausted: true, won: false });
    expect(conditions(['?na', 'Nt_91c2', 'T'], 100)).toEqual({ noWitness: true, exhausted: false, won: false });
    // The cache keeps one result per cap: the full search above does not answer for the small cap.
    expect(searchRepair(fields(['?na', 'Nt_91c2', 'T']), 100)).toMatchObject({ boundHit: true, statesExplored: 100 });
    expect(searchRepair(fields(['?na', 'Nt_91c2', 'T']))).toMatchObject({ boundHit: false, bound: 60000 });
  });

  it('names the first thing that went wrong in plain words', () => {
    const say = (answer: string[]) => {
      const { title, detail } = explainAttack(attack(answer), NAMES);
      return `${title}: ${detail}`;
    };
    const [first, second] = relay(NAMES);
    expect(say(relay(NAMES))).toBe(
      'Secret leaked through a relay: X learned Nt_91c2, and T believes it is talking to Q. No encryption was broken. '
      + 'Lowe\'s repaired protocol refuses the same deliveries: Delivery 2 gives Q the message {Nq_3f0a, Nt_91c2}_pkQ. '
      + 'The attacker cannot build it from what it holds at this point: it cannot get Nt_91c2. '
      + 'It can split pairs, open messages for its own key, encrypt with any public key and forward whole messages it has seen.',
    );
    expect(say([first, second, second])).toBe(
      'This agent has finished its run: Delivery 3 gives Q the message {Nq_3f0a, Nt_91c2}_pkQ. Q has already finished its run and receives nothing more.',
    );
    expect(say(['T: {Nq_3f0a, Q}_pkX'])).toBe(
      'The receiver refused this message: Delivery 1 gives T the message {Nq_3f0a, Q}_pkX. T expects a message of the form {?na, ?I}_pkT, so it refuses this one.',
    );
    expect(say(['T: [Nq_3f0a]_skT'])).toContain('The attacker cannot build this message: Delivery 1 gives T the message [Nq_3f0a]_skT.');
    expect(say(['T: [Nq_3f0a]_skT'])).toContain('it cannot get skT.');
    expect(say(['T: {Q, T, Q}_pkT'])).toBe(
      'A hole takes one whole term: Delivery 1 gives T the message {Q, T, Q}_pkT. In this checker the attacker fills each hole of {?na, ?I}_pkT with one whole term that it already holds, such as a name, a nonce or a message that it has seen. It does not put a list or a newly built message into one hole.',
    );
    expect(say([first])).toBe(
      'The attacker does not know the secret: No delivery was refused, but at the end X still cannot get Nt_91c2. A message encrypted for an honest agent can be opened only by that agent. Which honest agent could open T\'s answer and then send its contents to X?',
    );
    expect(say(openSession(NAMES))).toBe(
      'The responder knew it was talking to the attacker: X learned Nt_91c2, but T ran this session with X. A secret that T gives to the partner it chose is not a leak. T must believe that it is talking to an honest agent.',
    );
    const leaky = evaluateAttack(readDeliveries(relay(NAMES), NAMES).deliveries, needhamSchroeder(false));
    expect(explainAttack(leaky, NAMES).title).toBe('The repaired protocol leaked too');

    const repair = (answer: string[], bound?: number) => {
      const read = fields(answer);
      const { title, detail } = explainRepairOutcome(evaluateRepair(read, bound), read, NAMES);
      return `${title}: ${detail}`;
    };
    expect(repair(['?na', 'Nt_91c2', 'T'])).toBe(
      'No attack within the state cap: With message 2 = {?na, Nt_91c2, T}_pk?I, the lab\'s search expanded 5,264 states and emptied its frontier. In none of them does X learn Nt_91c2 while T believes it is talking to an honest agent. This holds for this model with one run of each role. It is not a proof for any number of runs.',
    );
    expect(repair(['?na', 'Nt_91c2'])).toBe(
      'The checker still finds an attack: With message 2 = {?na, Nt_91c2}_pk?I, the search found this trace: Q → X : {Nq_3f0a, Q}_pkX; X → T : {Nq_3f0a, Q}_pkT; T → X : {Nq_3f0a, Nt_91c2}_pkQ; X → Q : {Nq_3f0a, Nt_91c2}_pkQ; Q → X : {Nt_91c2}_pkX.',
    );
    expect(repair(['?na', 'Nt_91c2', 'T'], 100)).toBe(
      'The search stopped at its state cap: The search expanded 100 states and work remained. An unfinished search shows no attack, but it does not show that none exists, so it does not count as a repair.',
    );
  });

  it('stops the game on a wrong return type, a bad message, an argument to info() or too many calls', async () => {
    const attackGame = createProtocolChallenge('lowe-attack', { names: NAMES });
    const refuse = (answer: unknown, says: RegExp) => expect(() => attackGame.parseResult(answer)).toThrow(says);
    refuse('T: {Nq_3f0a, Q}_pkT', /must return a list of deliveries/);
    refuse(7, /must return a list of deliveries/);
    refuse(Array(MAX_DELIVERIES + 1).fill(relay(NAMES)[0]), /at most 8 deliveries/);
    refuse([new TextEncoder().encode('T: Q')], /Delivery 1 is bytes/);
    refuse([['T', 'Q']], /Delivery 1 must be text/);
    refuse([`T: ${'{'.repeat(MAX_DEPTH + 1)}Q${'}_pkT'.repeat(MAX_DEPTH + 1)}`], /at most 6 braces/);
    refuse([`T: {${'Q, '.repeat(100)}Q}_pkT`], /longer than 300 characters/);
    refuse(['{Nq_3f0a, Q}_pkT'], /must start with the agent who receives it/);
    refuse(['X: {Nq_3f0a, Q}_pkX'], /must start with the agent who receives it/);
    refuse(['T: {?na, Q}_pkT'], /no holes/);
    refuse(['T: {Na, Q}_pkT'], /"Na" is not a name, nonce or key of this game/);
    refuse(['T: {Nq_3f0a, Q}_pkT}'], /"}" is left over/);
    refuse(['T: {Nq_3f0a, Q}pkT'], /write "_" after "}"/);
    refuse(['T: g^Nq_3f0a'], /the character "\^"/);
    refuse(['T: '], /the message is empty/);
    refuse(['T: [Q]_pkT'], /private key of the signer/);
    // An emoji is one character, as in Python: it is named whole, and it counts once towards the length.
    refuse(['T: {Q}_pkT \u{1F600}'], /the character "\u{1F600}" cannot appear/u);
    refuse(['T: {Nq_3f0a, Q}_pkT\n'], /Delivery 1: a line break cannot appear in a message; write each message on one line/);
    refuse([`T:${' '.repeat(MAX_DELIVERY_TEXT - 3)}\u{1F600}`], /Delivery 1: the character/);
    refuse([`T:${' '.repeat(MAX_DELIVERY_TEXT - 2)}\u{1F600}`], /longer than 300 characters/);
    expect(attackGame.parseResult([' T :  { Nq_3f0a ,Q }_pkT '])).toMatchObject({ deliveries: [{ to: 'B' }] });

    const repairGame = createProtocolChallenge('lowe-repair', { names: NAMES });
    const reject = (answer: unknown, says: RegExp) => expect(() => repairGame.parseResult(answer)).toThrow(says);
    reject('?na', /list of texts/);
    reject(['?na'], /from 2 to 5 fields/);
    reject(['?na', 'Nt_91c2', 'T', 'T', 'T', 'T'], /from 2 to 5 fields/);
    reject(['Nt_91c2', '?na', 'T'], /Keep the two fields of message 2 first/);
    reject(['?na', 'T', 'Nt_91c2'], /Keep the two fields of message 2 first/);
    reject(['?na', 'Nt_91c2', 'Q'], /can name only itself \(T\) or the partner/);
    reject(['?na', 'Nt_91c2', 'pkX'], /can name only itself \(T\) or the partner/);
    reject(['?na', 'Nt_91c2', 'Nq_3f0a'], /does not know Nq_3f0a by that name/);
    reject(['?na', 'Nt_91c2', 'skT'], /never sends a private key/);
    reject(['?na', 'Nt_91c2', 'T, ?I'], /one field per list item/);
    reject(['?na', 'Nt_91c2', '{T}_pk?I'], /cannot be another encryption/);
    reject(['?na', 'Nt_91c2', '[T]_sk?I'], /only with its own key, skT/);
    reject(['?na', 'Nt_91c2', '[[T]_skT]_skT'], /sign one plain field/);
    reject(['?na', 'Nt_91c2', '?nb'], /not a hole of message 2/);
    reject(['?na', 'Nt_91c2', 7], /Field 3 must be text/);
    reject(['?na', 'Nt_91c2', new Uint8Array([84])], /Field 3 is bytes/);
    reject(['?na', 'Nt_91c2', `[${' '.repeat(MAX_FIELD_TEXT)}T]_skT`], /longer than 60 characters/);
    reject(['?na', 'Nt_91c2', `${' '.repeat(MAX_FIELD_TEXT - 1)}\u{1F600}`], /Field 3 .*the character/);
    expect(repairGame.parseResult(['?na', 'Nt_91c2', '[ ?I ]_skT', 'pk?I', 'pkT'])).toMatchObject({ fields: { length: 5 } });

    await expect(attackGame.oracles.info('please')).rejects.toThrow(/nothing between the parentheses/);
    await expect(attackGame.oracles.info(null)).rejects.toThrow(/ended/);
    const busy = createProtocolChallenge('lowe-attack', { names: NAMES });
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info(null);
    await expect(busy.oracles.info(null)).rejects.toThrow(/at most 8 calls/);
    const quiet = createProtocolChallenge('lowe-attack', { names: NAMES });
    await expect(quiet.oracles.info([])).resolves.toMatchObject({ initiator: 'Q' });
  });

  it('records the decisions with the result', async () => {
    const won = await finish('lowe-attack', relay(NAMES));
    expect(won.record).toEqual({
      exercise: 'lowe-attack',
      names: NAMES,
      returned: relay(NAMES),
      every_delivery_legal: true,
      refused_delivery: null,
      attacker_knows_secret: true,
      responder_deceived: true,
      repaired_protocol_refuses: true,
      trace: [
        'Q → X : {Nq_3f0a, Q}_pkX',
        'X → T : {Nq_3f0a, Q}_pkT',
        'T → X : {Nq_3f0a, Nt_91c2}_pkQ',
        'X → Q : {Nq_3f0a, Nt_91c2}_pkQ',
        'Q → X : {Nt_91c2}_pkX',
      ],
    });
    expect((await finish('lowe-attack', ['Q: {Nq_3f0a, Nt_91c2}_pkQ'])).record).toMatchObject({ every_delivery_legal: false, refused_delivery: 1 });
    const repaired = await finish('lowe-repair', ['?na', 'Nt_91c2', '?I']);
    expect(repaired.record).toMatchObject({
      exercise: 'lowe-repair',
      returned: ['?na', 'Nt_91c2', '?I'],
      message_2: '{?na, Nt_91c2, ?I}_pk?I',
      attack_found: true,
      frontier_emptied: true,
      state_cap: 60000,
    });
    expect((repaired.record as { witness: string[] }).witness).toHaveLength(5);
  });
});

async function namesOf(game: ReturnType<typeof createProtocolChallenge>): Promise<GameNames> {
  const given = (await game.oracles.info(null)) as Record<string, string>;
  return {
    initiator: given.initiator,
    responder: given.responder,
    attacker: given.attacker,
    initiatorNonce: given.initiator_nonce,
    responderNonce: given.responder_nonce,
  };
}
