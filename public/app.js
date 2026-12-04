import { splitTargetList } from './split.js';
import { toCsv } from './csv.js';

const $ = (id) => document.getElementById(id);
const CONCURRENCY = 5;
let lastResults = [];

/** Run `fn(item)` over `items` with at most `limit` in flight; one failure never stops the rest. */
export async function runBatch(items, fn, limit = CONCURRENCY) {
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      await fn(items[i], i);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
}

async function checkOne(target) {
  try {
    const res = await fetch('/api/check', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ target }),
    });
    const body = await res.json();
    if (!res.ok) return { target, error: body.error || `HTTP ${res.status}` };
    return body;
  } catch (e) {
    return { target, error: `Request failed: ${e.message}` };
  }
}

function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') n.className = v; else n[k] = v; // textContent only: results come from remote servers
  }
  n.append(...kids);
  return n;
}

function checkCell(check) {
  if (!check) return el('td', { class: 'c-na', textContent: 'n/a' });
  return el('td', { class: `c-${check.pass ? 'pass' : check.outcome}`, textContent: check.pass ? 'pass' : check.outcome, title: check.reason });
}

function renderRow(tr, r) {
  tr.replaceChildren();
  const status = r.error !== undefined ? 'INVALID' : r.status;
  const first = el('td', { class: 'mono' }, r.target);
  const badge = el('span', { class: `badge s-${status}`, textContent: status });
  const second = el('td', {}, badge);
  const message = r.error ?? r.hint;
  if (message) second.append(el('div', { class: 'hint', textContent: message }));
  if (r.checks) {
    const raw = [...r.checks, r.tls12].filter(Boolean).map((c) => `$ ${c.name} (${c.durationMs} ms)\n${c.raw}`).join('\n\n');
    first.append(el('details', {}, el('summary', { textContent: 'Raw OpenSSL output' }), el('pre', { textContent: raw })));
  }
  tr.append(first, second);
  if (r.checks) tr.append(...r.checks.map(checkCell), checkCell(r.tls12));
  else tr.append(el('td'), el('td'), el('td'), el('td'));
}

async function onRun() {
  const { targets, truncated } = splitTargetList($('targets').value);
  const notice = $('notice');
  notice.hidden = !truncated;
  notice.textContent = truncated ? 'Only the first 100 endpoints were checked.' : '';
  if (!targets.length) return;
  $('run').disabled = true;
  $('csv').disabled = true;
  const body = document.querySelector('#results tbody');
  body.replaceChildren();
  $('results').hidden = false;
  lastResults = new Array(targets.length);
  const rows = targets.map((t) => {
    const tr = el('tr');
    renderRow(tr, { target: t, status: 'PENDING', hint: 'checking…' });
    body.append(tr);
    return tr;
  });
  let done = 0;
  const progress = $('progress');
  progress.textContent = `0 / ${targets.length}`;
  await runBatch(targets, async (t, i) => {
    const r = await checkOne(t);
    lastResults[i] = r;
    renderRow(rows[i], r);
    progress.textContent = `${++done} / ${targets.length}`;
  });
  progress.textContent = `Done: ${targets.length} checked`;
  $('run').disabled = false;
  $('csv').disabled = false;
}

function onCsv() {
  const blob = new Blob([toCsv(lastResults.filter(Boolean))], { type: 'text/csv' });
  const a = el('a', { href: URL.createObjectURL(blob), download: `pqc-check-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.csv` });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

if (typeof document !== 'undefined') {
  $('run').addEventListener('click', onRun);
  $('csv').addEventListener('click', onCsv);
}
