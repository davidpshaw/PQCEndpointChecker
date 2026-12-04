import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runBatch } from '../public/app.js';

test('runBatch never exceeds the concurrency limit and visits every item', async () => {
  let active = 0, peak = 0;
  const seen: number[] = [];
  await runBatch([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], async (n: number) => {
    active++; peak = Math.max(peak, active);
    await new Promise((r) => setTimeout(r, 5));
    seen.push(n); active--;
  }, 3);
  assert.equal(peak, 3);
  assert.equal(seen.length, 10);
});
