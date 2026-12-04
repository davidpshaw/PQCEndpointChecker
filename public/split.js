// Pure helper shared by the page and the tests.
export function splitTargetList(text, max = 100) {
  const seen = new Set();
  const targets = [];
  let truncated = false;
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const key = line.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    if (targets.length >= max) { truncated = true; continue; }
    targets.push(line);
  }
  return { targets, truncated };
}
