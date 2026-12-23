import { addNativeKitNotice } from './native-kit-notice';
/**
 * student-challenge.ts — the words and settings of the Challenge panel.
 *
 * The panel itself is a shared component. The game and its rules are in challenge/needham-schroeder.ts.
 */

import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import loweAttackSolution from '../python/solutions/lowe_attack.py?raw';
import loweRepairSolution from '../python/solutions/lowe_repair.py?raw';
import loweAttackStarter from '../python/starters/lowe_attack.py?raw';
import loweRepairStarter from '../python/starters/lowe_repair.py?raw';
import {
  INFO_LIMIT,
  MAX_DELIVERIES,
  MAX_FIELDS,
  MIN_FIELDS,
  createProtocolChallenge,
  type AttackAnswer,
  type RepairAnswer,
} from './challenge/needham-schroeder.ts';
import { needhamSchroeder } from './symbolic/protocol.ts';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return []; }';

const STATE_CAP = needhamSchroeder(true).bound.toLocaleString('en-US');

const LOWE_1995 = {
  href: 'https://doi.org/10.1016/0020-0190(95)00144-2',
  label: 'Lowe (1995), An attack on the Needham-Schroeder public-key authentication protocol',
};
const LOWE_1996 = {
  href: 'https://doi.org/10.1007/3-540-61042-1_43',
  label: 'Lowe (1996), Breaking and fixing the Needham-Schroeder public-key protocol using FDR',
};
const NEEDHAM_SCHROEDER = {
  href: 'https://doi.org/10.1145/359657.359659',
  label: 'Needham and Schroeder (1978), Using encryption for authentication in large networks of computers',
};

const ATTACK_API =
  'def build_input(oracle) -> list[str]. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "initiator", "responder" and "attacker" (one capital letter each), "initiator_nonce", "responder_nonce", the steps of both agents in "initiator_script" and "responder_script", and "attacker_knows". Return a list of texts.';

const REPAIR_API =
  'def build_input(oracle) -> list[str]. oracle.info() returns the same dictionary as in the first exercise. Its "message_2_fields" is the list ["?na", responder nonce]. Return the fields of your message 2 as a list of texts.';

const QUICK_REFERENCE =
  'In this lab, <code>build_input(oracle)</code> returns a list of texts, for example <code>return ["T: {Nq_3f0a, Q}_pkT"]</code> or <code>return ["?na", "Nt_91c2", "T"]</code>. <code>+</code> joins two texts or two lists, and <code>", ".join(parts)</code> joins a list of texts with commas.';

export const loweAttack: StudentExercise<AttackAnswer | RepairAnswer> = {
  id: 'protocol-lowe-attack',
  label: 'Relay one session into another (Lowe’s attack)',
  description:
    'The initiator starts a session with the attacker, who is a registered agent with its own key pair. The responder answers whoever starts a session with it. Every message passes through the attacker.',
  inputHint:
    'Return a list of deliveries. Each one is a text: the agent who receives the message, a colon, then the message, for example "T: {Nq_3f0a, Q}_pkT". {x, y}_pkT means x and y encrypted with the public key of T.',
  apiHint: ATTACK_API,
  metric: {
    kind: 'build',
    explanation:
      'Success is the share of fresh games you won. A game counts as won only when every delivery is a move that the lab’s attacker can make, the attacker can then get the responder’s nonce, the responder believes that it is talking to an honest agent, and the same deliveries fail against Lowe’s repaired protocol. The result is about this lab’s symbolic model. It says nothing about real software.',
  },
  card: {
    construction:
      'This is the protocol from the checker above, with new names in every game. A nonce is a new random value that an agent makes for one run. The initiator sends its nonce and its name to the attacker, encrypted with the attacker’s public key. The responder answers with both nonces, encrypted for the partner named in the first message. The initiator then returns the responder’s nonce to its partner. A message encrypted for an agent opens only with that agent’s private key.',
    game:
      'Every honest message goes to the attacker first. Your deliveries decide what each honest agent receives and in which order. An honest agent sends its next message as soon as it can. After your last delivery, the lab checks whether the attacker can get the responder’s nonce and whom the responder believes it is talking to.',
    budget: `Reading the game is free, and you may do it up to ${INFO_LIMIT} times. You get one answer per game: at most ${MAX_DELIVERIES} deliveries.`,
    predict:
      'Before you run anything: how many deliveries does the attack need? Which message does the attacker build itself, and which one does it forward without reading it?',
    notes: [
      'The attacker can split pairs, open messages encrypted for its own key, put known values into pairs and encryptions, and forward whole messages it has seen. It cannot open a message encrypted for someone else.',
      'Each game gives the agents and the nonces new names, so a program must read them from oracle.info().',
    ],
    links: [LOWE_1995, NEEDHAM_SCHROEDER],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: loweAttackStarter, apiHint: ATTACK_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: loweAttackSolution,
    title: 'Encrypt the opening again for the responder, then forward its answer',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'The initiator’s first message is encrypted for the attacker, so the attacker reads the initiator’s nonce and encrypts the same two fields for the responder. The message still names the initiator, so the responder believes that the initiator started this session, and it answers the initiator. The attacker cannot open that answer, but it forwards it unchanged. The initiator sees its own nonce and accepts it. Then it sends the responder’s nonce to its own partner, the attacker. No encryption was broken. In Lowe’s repaired protocol the answer also names the responder. The initiator expects the attacker’s name there, so it refuses the forwarded answer.',
  },
  createGame: () => createProtocolChallenge('lowe-attack'),
};

export const loweRepair: StudentExercise<AttackAnswer | RepairAnswer> = {
  id: 'protocol-lowe-repair',
  label: 'Add the field that stops the relay (Lowe’s repair)',
  description:
    'Message 2 is the responder’s answer. It holds ?na, the nonce that the responder received, and the responder’s own nonce, encrypted for ?I, the partner named in the first message. You may add fields to this message.',
  inputHint:
    `Return the fields of message 2 as a list of texts: first "?na" and the responder’s nonce, then up to ${MAX_FIELDS - MIN_FIELDS} fields that you add. An added field is ?na, ?I, the responder’s name, its nonce, the public key of the responder or of ?I, or one of these signed by the responder, such as "[?I]_skT".`,
  apiHint: REPAIR_API,
  metric: {
    kind: 'build',
    explanation:
      `Success is the share of fresh games you won. A game counts as won only when the lab’s search, run on the protocol with your message 2, empties its frontier within its cap of ${STATE_CAP} states without finding an attack. A finite search is not a proof: the result covers this model with one run of each role. It says nothing about real software.`,
  },
  card: {
    construction:
      'The responder sends your fields encrypted for ?I. The initiator checks the same fields from its own side: its own nonce in place of ?na, its own name in place of ?I, the partner it chose in place of the responder’s name, and any value in place of the responder’s nonce.',
    game:
      'The lab builds the protocol with your message 2 and runs the same breadth-first search as the checker above. It tries every order of the messages in one run of each role. At each step it tries every message that the attacker can deliver under the rules of the first exercise. The frontier is the list of states that the search still has to look at.',
    budget: `Reading the game is free, up to ${INFO_LIMIT} times. You get one answer per game: ${MIN_FIELDS} to ${MAX_FIELDS} fields. The search stops after ${STATE_CAP} states.`,
    predict:
      'Before you run anything: in the relay, whose name does the initiator expect in an added field, and whose name does the forwarded answer carry? For which added field are these two names different?',
    notes: [
      'The first search of a run can take a second. The next games reuse its result, because new names for the agents change nothing for the search.',
      'Finding no attack within the cap is not a proof that the protocol is secure for any number of runs.',
    ],
    links: [LOWE_1996, LOWE_1995],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: loweRepairStarter, apiHint: REPAIR_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: loweRepairSolution,
    title: 'Name the responder in message 2',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'With the responder’s own name in message 2, the initiator checks that the answer names the partner it chose. In the relay the initiator chose the attacker, but the forwarded answer names the responder, so the initiator refuses it and never sends the nonce. The attacker cannot write a new answer with its own name in it, because that needs the responder’s nonce. Adding ?I does not help: the responder writes the initiator’s name, which is exactly what the initiator checks. This is Lowe’s repair. The search shows that no attack exists in this model within the cap. It is not a proof for any number of runs.',
  },
  createGame: () => createProtocolChallenge('lowe-repair'),
};

export function mountProtocolCheckerChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [loweAttack, loweRepair],
    kind: 'Build',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Make the attacker learn the responder’s secret nonce with Lowe’s relay, then add the field to message 2 that stops it.',
    intro:
      'The checker above finds Lowe’s attack by searching. Now you write the attack yourself: your program lists the messages that the attacker delivers, and the lab checks each one with the same rules. Then you repair message 2 and let the same search look for an attack that is left. No encryption is broken in either exercise.',
    rules:
      `Every game gives the three agents new one-letter names and the two nonces new names. In the first exercise you win when every delivery is a move that the attacker can make, the attacker learns the responder’s nonce, the responder believes that it is talking to an honest agent, and Lowe’s repaired protocol refuses the same deliveries. In the second exercise you win when the search empties its frontier within ${STATE_CAP} states without finding an attack. An answer in the wrong format, an exception or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with new names. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received from oracle.info() and the lab’s reason for the result of the last game.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before you write code, draw the five messages of the relay: who sends each one, who receives it, and who can open it.',
        'Run the starter of the first exercise and read what it prints. Then write the deliveries and measure them.',
        'Change your first delivery so that it names the attacker instead of the initiator. Explain why the attacker learns the nonce but the game is lost.',
        'In the second exercise, add ?I and measure it. Then add the responder’s name instead and compare the two results.',
        'Explain why a search that finds no attack within its cap is not a proof that the protocol is secure.',
      ],
      handIn: 'Hand in both programs, the exported results and your answers to steps 3 and 5.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'protocol-checker-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'protocol-checker-challenge.json',
    onMount: (mounted) => {
      addNativeKitNotice(mounted);
      // The shared quick reference says that build_input() returns bytes. In this lab it returns a list of texts.
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('serialized bytes')) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes('byte format on the card')) item.remove();
      }
    },
  });
}
