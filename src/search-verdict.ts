type SearchEvidence = { found: boolean; boundHit: boolean };

export function searchOutcome(evidence: SearchEvidence | null) {
  if (!evidence) return 'idle';
  if (evidence.found) return 'witness';
  return evidence.boundHit ? 'capped' : 'exhausted';
}
