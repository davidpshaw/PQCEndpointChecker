import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createLimiter } from '../src/limit.ts';

test('limiter never runs more than n tasks at once and returns each result', async () => {
  const limit = createLimiter(2);
  let active = 0, peak = 0;
  const out = await Promise.all(Array.from({ length: 8 }, (_, i) => limit(async () => {
    active++; peak = Math.max(peak, active);
    await new Promise((r) => setTimeout(r, 5));
    active--; return i;
  })));
  assert.equal(peak, 2);
  assert.deepEqual(out, [0, 1, 2, 3, 4, 5, 6, 7]);
});
test('limiter keeps going after a task throws', async () => {
  const limit = createLimiter(1);
  await assert.rejects(limit(async () => { throw new Error('x'); }));
  assert.equal(await limit(async () => 7), 7);
});
