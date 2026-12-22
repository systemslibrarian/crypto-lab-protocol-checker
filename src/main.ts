import './style.css';
import { mountApp } from './ui.ts';
import { runSearch } from './symbolic/search.ts';
import { needhamSchroeder } from './symbolic/protocol.ts';
import { mountProtocolCheckerChallenge } from './student-challenge.ts';

// Dev-only self-check: shout in the console if the headline result regresses,
// without adding weight to the shipped bundle.
if (import.meta.env.DEV) {
  const lowe = runSearch(needhamSchroeder(false));
  const fixed = runSearch(needhamSchroeder(true));
  console.group('crypto-lab-protocol-checker: engine self-check');
  console.log('NSPK — attack found:', lowe.found, '· trace length:', lowe.trace.length);
  console.log('NSL  — attack found:', fixed.found, '(should be false)');
  console.groupEnd();
}

mountApp(document.querySelector<HTMLDivElement>('#app')!);

const challenge = document.getElementById('challenge');
if (challenge) {
  mountProtocolCheckerChallenge(challenge);

  // Earlier Challenge links in the Crypto Lab catalog used these two names.
  const openOldLinks = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: 'start' });
  };
  openOldLinks();
  window.addEventListener('hashchange', openOldLinks);
}
