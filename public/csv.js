// CSV export (RFC 4180). Pure, so it is unit-tested from node.
const HEADER = ['target', 'status', 'hybrid', 'x25519', 'p256', 'tls12_p256', 'hint'];

function cell(value) {
  let s = value == null ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // stop spreadsheets treating hostnames as formulas
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

const passFail = (c) => (c ? (c.pass ? 'pass' : 'fail') : 'n/a');

export function toCsv(results) {
  const rows = results.map((r) => {
    if (r.error !== undefined) return [r.target, 'INVALID', '', '', '', '', r.error];
    const by = (name) => (r.checks || []).find((c) => c.name === name);
    return [r.target, r.status, passFail(by('hybrid')), passFail(by('x25519')), passFail(by('p256')), passFail(r.tls12), r.hint ?? ''];
  });
  return [HEADER, ...rows].map((row) => row.map(cell).join(',')).join('\r\n') + '\r\n';
}
