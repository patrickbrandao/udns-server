/** Numbers that look random and are the same for the same seed, so that a failure can be repeated. */
export function randomOf(seed: number) {
  let state = seed;
  /** An integer from 0 to `below` - 1 (mulberry32). */
  const next = (below: number): number => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) % below;
  };
  return {
    next,
    pick: <T>(items: readonly T[]): T => items[next(items.length)] as T,
    /** True in one of `n` times. */
    oneIn: (n: number) => next(n) === 0,
  };
}
