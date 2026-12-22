/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/needham-schroeder.ts';
export const testFile = 'src/challenge/needham-schroeder.test.ts';

const contract = 'pins the free info calls, the limits and what info() discloses';
const preset = "builds exactly the lab's repaired preset from Lowe's field";
const fresh = 'draws new names and nonces for every game';
const attackConditions = 'needs a legal relay, the secret, a deceived responder and a refusal by the repaired protocol, each on its own';
const moves = "accepts a delivery only when the lab's attacker can make that move";
const repairConditions = 'needs a finished search without a witness, each on its own';
const words = 'names the first thing that went wrong in plain words';
const errors = 'stops the game on a wrong return type, a bad message, an argument to info() or too many calls';
const record = 'records the decisions with the result';

const WON = 'won: legal && secret && deceived && repairedRefuses,';

export const mutations = [
  // Exercise 1: the four win conditions, each removed or loosened on its own.
  { name: 'a refused delivery is forgiven', owner: attackConditions, before: WON, after: 'won: secret && deceived && repairedRefuses,' },
  { name: 'the secret is not needed', owner: attackConditions, before: WON, after: 'won: legal && deceived && repairedRefuses,' },
  { name: 'the responder need not be deceived', owner: attackConditions, before: WON, after: 'won: legal && secret && repairedRefuses,' },
  { name: 'the repaired protocol need not refuse', owner: attackConditions, before: WON, after: 'won: legal && secret && deceived,' },
  { name: 'the repaired replay is never asked', owner: attackConditions,
    before: 'const repairedRefuses = !repaired.reached;', after: 'const repairedRefuses = true;' },
  { name: 'a responder that talks to the attacker counts as deceived', owner: attackConditions,
    before: "const deceived = !!peer && peer.t === 'name' && guard.honest.includes(peer.v);",
    after: "const deceived = !!peer && peer.t === 'name';" },
  { name: 'the initiator nonce counts as the secret', owner: attackConditions,
    before: 'const secret = canSynth(proto.goal, closureSet(known), known.map((fact) => fact.term));',
    after: 'const secret = canSynth(nonce(LAB_NAMES.initiatorNonce), closureSet(known), known.map((fact) => fact.term));' },
  { name: 'a refused replay still reaches the goal', owner: attackConditions,
    before: 'reached: legal && secret && deceived,', after: 'reached: secret && deceived,' },
  { name: 'the repaired preset is the vulnerable one', owner: record,
    before: 'repairedPreset: Protocol = needhamSchroeder(true),', after: 'repairedPreset: Protocol = needhamSchroeder(false),' },

  // Exercise 1: what counts as a move of the attacker.
  { name: 'a finished agent is not checked', owner: moves,
    before: 'if (progress[i] >= steps.length) {', after: 'if (false) {' },
  { name: 'the attacker may send what it cannot build', owner: moves,
    before: 'if (!canSynth(message, closure, held)) {', after: 'if (false && !canSynth(message, closure, held)) {' },
  { name: 'the receiver pattern is not checked first', owner: moves,
    before: 'if (!unify(pattern, message, subst[i])) {', after: 'if (false) {' },
  { name: 'any matching message is a move', owner: moves,
    before: 'const move = produce(pattern, subst[i], known).find((s) => canon(apply(steps[progress[i]].msg, s)) === canon(message));',
    after: 'const move = unify(pattern, message, subst[i]);' },
  { name: 'the opening messages are not sent', owner: moves,
    before: 'proto.instances.forEach((_, i) => sendAll(i));', after: 'void sendAll;' },
  { name: 'a receiver never answers', owner: moves,
    before: 'wire.push({ from: proto.attacker, to, message });\n    sendAll(i);', after: 'wire.push({ from: proto.attacker, to, message });' },
  { name: 'the missing part is not named', owner: moves,
    before: 'return canSynth(term.k, closure, held) ? missingPart(term.m, closure, held) ?? term : missingPart(term.k, closure, held) ?? term.k;',
    after: 'return term;' },
  { name: 'a missing signing key is not named', owner: words,
    before: 'return closure.has(canon(priv(term.by))) ? missingPart(term.m, closure, held) ?? term : priv(term.by);',
    after: 'return closure.has(canon(priv(term.by))) ? missingPart(term.m, closure, held) ?? term : term;' },
  { name: 'the explanations skip the secret', owner: words,
    before: '  if (!result.secret) {', after: '  if (!result.deceived) {' },

  // Exercise 2: the two win conditions, the cap and the cache.
  { name: 'an attack found is forgiven', owner: repairConditions,
    before: 'won: noWitness && exhausted,', after: 'won: exhausted,' },
  { name: 'an unfinished search counts', owner: repairConditions,
    before: 'won: noWitness && exhausted,', after: 'won: noWitness,' },
  { name: 'the cap is never reported', owner: repairConditions,
    before: 'const exhausted = !search.boundHit;', after: 'const exhausted = true;' },
  { name: 'a smaller cap is ignored', owner: repairConditions,
    before: 'const cap = bound ?? proto.bound;', after: 'const cap = proto.bound;' },
  { name: 'the cache forgets the cap', owner: repairConditions,
    before: "const key = `${cap}#${fields.map(canon).join('|')}`;", after: "const key = fields.map(canon).join('|');" },

  // Exercise 2: how the initiator reads the repaired message 2.
  { name: 'the responder name stays the responder for the initiator', owner: preset,
    before: '[canon(name(responder.actor)), name(initiator.peer!)],', after: '[canon(name(responder.actor)), name(responder.actor)],' },
  { name: '?I becomes the chosen peer', owner: preset,
    before: "[canon(vName('I')), name(initiator.actor)],", after: "[canon(vName('I')), name(initiator.peer!)]," },
  { name: '?na becomes the initiator name', owner: preset,
    before: "[canon(v('na')), nonce(LAB_NAMES.initiatorNonce)],", after: "[canon(v('na')), name(initiator.actor)]," },
  { name: 'message 2 goes to the responder key', owner: preset,
    before: 'const sent = enc(body(fields), reply.k);', after: 'const sent = enc(body(fields), pub(name(responder.actor)));' },

  // Limits and the rules for answers.
  { name: 'more free calls than the page says', owner: contract,
    before: 'export const INFO_LIMIT = 8;', after: 'export const INFO_LIMIT = 9;' },
  { name: 'the call limit is not enforced', owner: errors,
    before: 'publicLimit: INFO_LIMIT,', after: 'publicLimit: INFO_LIMIT + 1,' },
  { name: 'more deliveries than the page says', owner: contract,
    before: 'export const MAX_DELIVERIES = 8;', after: 'export const MAX_DELIVERIES = 9;' },
  { name: 'the delivery count is not enforced', owner: errors,
    before: 'if (raw.length > MAX_DELIVERIES)', after: 'if (raw.length > MAX_DELIVERIES + 1)' },
  { name: 'long deliveries are accepted', owner: errors,
    before: 'if (characters(entry) > MAX_DELIVERY_TEXT)', after: 'if (characters(entry) > MAX_DELIVERY_TEXT + 100)' },
  { name: 'deeper messages are accepted', owner: errors,
    before: 'if (depth > MAX_DEPTH)', after: 'if (depth > MAX_DEPTH + 1)' },
  { name: 'more fields than the page says', owner: contract,
    before: 'export const MAX_FIELDS = 5;', after: 'export const MAX_FIELDS = 6;' },
  { name: 'the field count is not enforced', owner: errors,
    before: 'if (raw.length < MIN_FIELDS || raw.length > MAX_FIELDS)', after: 'if (raw.length < MIN_FIELDS || raw.length > MAX_FIELDS + 1)' },
  { name: 'long fields are accepted', owner: errors,
    before: 'if (characters(entry) > MAX_FIELD_TEXT)', after: 'if (characters(entry) > MAX_FIELD_TEXT + 10)' },
  { name: 'the first two fields may change', owner: errors,
    before: 'if (keep.some((term, index) => canon(term) !== canon(fields[index]))) {', after: 'if (false) {' },
  { name: 'a delivery may contain holes', owner: errors,
    before: 'const words = vocabulary(names, false);', after: 'const words = vocabulary(names, true);' },
  { name: 'the responder may sign with any key', owner: errors,
    before: 'if (canon(term.by) !== canon(own)) {', after: 'if (false) {' },
  { name: 'a signature may hold anything', owner: errors,
    before: 'if (!plainResponderField(term.m)) {', after: 'if (false) {' },
  { name: 'the responder may name any public key', owner: errors,
    before: "return term.t === 'pub' && [own, canon(vName('I'))].includes(canon(term.of));", after: "return term.t === 'pub';" },
  { name: 'the responder may use the initiator nonce', owner: errors,
    before: 'const allowed = [canon(v(\'na\')), canon(vName(\'I\')), own, canon(nonce(LAB_NAMES.responderNonce))];',
    after: 'const allowed = [canon(v(\'na\')), canon(vName(\'I\')), own, canon(nonce(LAB_NAMES.responderNonce)), canon(nonce(LAB_NAMES.initiatorNonce))];' },
  { name: 'bytes are quietly turned into text', owner: errors,
    before: 'const where = `Delivery ${index + 1}`;\n    if (typeof entry !== \'string\') {',
    after: 'const where = `Delivery ${index + 1}`;\n    if (entry instanceof Uint8Array) entry = new TextDecoder().decode(entry);\n    if (typeof entry !== \'string\') {' },
  { name: 'the attacker may receive a delivery', owner: errors,
    before: 'const receivers = new Map([[names.initiator, LAB_NAMES.initiator], [names.responder, LAB_NAMES.responder]]);',
    after: 'const receivers = new Map([[names.initiator, LAB_NAMES.initiator], [names.responder, LAB_NAMES.responder], [names.attacker, LAB_NAMES.responder]]);' },
  { name: 'length counts UTF-16 units, not characters as Python does', owner: errors,
    before: 'const characters = (text: string): number => Array.from(text).length;', after: 'const characters = (text: string): number => text.length;' },
  { name: 'an emoji is named by half a character', owner: errors,
    before: 'throw new Error(`the character "${String.fromCodePoint(text.codePointAt(index)!)}" cannot appear in a message`);',
    after: 'throw new Error(`the character "${character}" cannot appear in a message`);' },
  { name: 'a line break is named as an odd character', owner: errors,
    before: "} else if (character === '\\n' || character === '\\r') {", after: '} else if (false) {' },
  { name: 'info() accepts an argument', owner: errors,
    before: 'if (!empty) throw', after: 'if (false && !empty) throw' },

  // What each game draws fresh.
  { name: 'every game has the same letters', owner: fresh,
    before: 'const letter = NAME_POOL[byte % NAME_POOL.length];', after: 'const letter = NAME_POOL[letters.length];' },
  { name: 'the top bytes are not rejected', owner: fresh,
    before: 'if (byte >= 252) continue;', after: 'if (byte >= 256) continue;' },
  { name: 'two agents may share a letter', owner: fresh,
    before: 'if (!letters.includes(letter)) letters.push(letter);', after: 'letters.push(letter);' },
  { name: 'the page letters A, B and M may play other roles', owner: fresh,
    before: "export const NAME_POOL = 'CDEFHJLPQRSTUVWXYZ';", after: "export const NAME_POOL = 'ABMDEFHJLPQRSTUVWX';" },
  { name: 'the nonce names never change', owner: fresh,
    before: "const suffix = (): string => Array.from(random(2), (byte) => byte.toString(16).padStart(2, '0')).join('');",
    after: "const suffix = (): string => (random(2), '0000');" },
  { name: 'games keep the lab names', owner: fresh,
    before: 'const names = options.names ?? drawNames();', after: 'const names = options.names ?? LAB_NAMES;' },

  // What info() discloses.
  { name: 'the attacker key is withheld', owner: contract,
    before: 'attacker_knows: known.map((fact) => show(fact.term, names)),',
    after: "attacker_knows: known.filter((fact) => fact.term.t !== 'priv').map((fact) => show(fact.term, names))," },
  { name: 'the responder script is shown twice', owner: contract,
    before: 'initiator_script: script(LAB_INITIATOR, names),', after: 'initiator_script: script(LAB_RESPONDER, names),' },
  { name: 'the initiator nonce is not disclosed', owner: contract,
    before: 'initiator_nonce: names.initiatorNonce,', after: 'initiator_nonce: names.responderNonce,' },
  { name: 'the wrong nonce is named as the secret', owner: contract,
    before: 'responder_nonce: names.responderNonce,', after: 'responder_nonce: names.initiatorNonce,' },
  { name: 'message 2 loses a field in info()', owner: contract,
    before: "message_2_fields: ['?na', names.responderNonce],", after: "message_2_fields: ['?na']," },

  // The post-game record.
  { name: 'the refused delivery is not recorded', owner: record,
    before: 'refused_delivery: result.vulnerable.refusal?.delivery ?? null,', after: 'refused_delivery: null,' },
];
