import { describe, expect, it } from 'vitest';
import { searchOutcome } from './search-verdict.ts';

describe('ordinary presentation of search evidence', () => {
  it('distinguishes missing evidence, a truncated search, and full exhaustion', () => {
    expect(searchOutcome(null)).toBe('idle');
    expect(searchOutcome({ found: false, boundHit: true })).toBe('capped');
    expect(searchOutcome({ found: false, boundHit: false })).toBe('exhausted');
  });

  it('preserves the classification when a witness is supplied', () => {
    expect(searchOutcome({ found: true, boundHit: false })).toBe('witness');
  });
});
