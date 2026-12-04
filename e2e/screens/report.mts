import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

/** The marker that lets the workflow find and update its own comment. */
export const MARKER = '<!-- fstp-ui-screens -->';

/**
 * At most this many before and after pairs show as pictures: the
 * workflow attaches them with `gh pr comment --attach`, which takes 50
 * files per comment. The rest are named without a picture.
 */
const MAX_PAIRS = 25;

interface PageProblems {
  readonly name: string;
  readonly path: string;
  readonly problems: readonly string[];
}

function pictures(dir: string): Map<string, string> {
  const out = new Map<string, string>();
  if (!existsSync(dir)) return out;
  for (const f of readdirSync(dir).sort()) {
    if (f.endsWith('.png')) out.set(f, createHash('sha256').update(readFileSync(join(dir, f))).digest('hex'));
  }
  return out;
}

function problems(dir: string): Map<string, PageProblems> {
  const out = new Map<string, PageProblems>();
  const f = join(dir, 'problems.jsonl');
  if (!existsSync(f)) return out;
  for (const line of readFileSync(f, 'utf8').split('\n')) {
    if (line.trim() === '') continue;
    const p = JSON.parse(line) as PageProblems;
    out.set(p.name, p);
  }
  return out;
}

/** Text for a Markdown table cell or list item: no markup, no line breaks. */
function plain(s: string): string {
  return s.replace(/[\r\n]+/g, ' ').replace(/[<>|`*_[\]]/g, (c) => `\\${c}`).slice(0, 300);
}

/**
 * The changed pictures grouped by the page path they show, in the order
 * of the first change. A picture is named `<screen>.<view>.png`, and the
 * problems file of either side gives the path of each screen.
 */
function byPage(
  changed: readonly string[],
  pa: ReadonlyMap<string, PageProblems>,
  pb: ReadonlyMap<string, PageProblems>,
): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const n of changed) {
    const screen = n.split('.')[0] ?? n;
    const path = pa.get(screen)?.path ?? pb.get(screen)?.path ?? screen;
    const g = out.get(path);
    if (g === undefined) out.set(path, [n]);
    else g.push(n);
  }
  return out;
}

function main(): number {
  const out = process.argv[2];
  if (out === undefined) {
    console.error('usage: node e2e/screens/report.mts <out-dir>');
    return 64;
  }
  // Relative paths: `gh pr comment --attach` uploads each one and puts
  // its address in their place.
  const img = '.';
  const attach: string[] = [];
  const before = pictures(join(out, 'before'));
  const after = pictures(join(out, 'after'));
  const names = [...new Set([...before.keys(), ...after.keys()])].sort();
  const changed = names.filter((n) => before.get(n) !== after.get(n));
  const pb = problems(join(out, 'before'));
  const pa = problems(join(out, 'after'));

  const fresh: string[] = [];
  const known: string[] = [];
  const missing: string[] = [];
  const fixed: string[] = [];
  for (const [name, p] of pa) {
    const had = new Set(pb.get(name)?.problems ?? []);
    for (const x of p.problems) (had.has(x) ? known : fresh).push(`\`${p.path}\` (${name}): ${plain(x)}`);
  }
  for (const [name, p] of pb) {
    const now = new Set(pa.get(name)?.problems ?? []);
    if (pa.has(name)) for (const x of p.problems) if (!now.has(x)) fixed.push(`\`${p.path}\` (${name}): ${plain(x)}`);
    if (!pa.has(name)) missing.push(`\`${p.path}\` (${name}) was not photographed on this side`);
  }
  // A page the after side never reached failed before its picture: that is new too.
  for (const n of names) if (!after.has(n)) fresh.push(`${plain(n)}: no picture on this side (the page did not open)`);

  const lines: string[] = [MARKER, '### Page pictures', ''];
  lines.push(
    `${changed.length} of ${names.length} pictures changed. ` +
      `Pages and views come from \`e2e/screens/pages.ts\`, taken on \`fstp-e2e-cell\` with synthetic data.`,
    '',
  );
  if (fresh.length > 0) {
    lines.push('#### New page problems (this check fails)', '', ...fresh.map((x) => `- ${x}`), '');
  }
  if (changed.length > 0) {
    lines.push('#### Changed', '');
    const row = (n: string): string => {
      const label = plain(n.replace(/\.png$/, ''));
      if (attach.length + 2 > MAX_PAIRS * 2) return `| ${label} | not shown | not shown |`;
      const pic = (side: string): string => {
        attach.push(`${img}/${side}/${n}`);
        return `![${side}](${img}/${side}/${n})`;
      };
      const b = before.has(n) ? pic('before') : 'new page';
      const a = after.has(n) ? pic('after') : 'no picture';
      return `| ${label} | ${b} | ${a} |`;
    };
    // One group per page path: the people and views of one page show the
    // same change, so one pair is open and the rest fold under it.
    for (const [path, group] of byPage(changed, pa, pb)) {
      const lead = group.find((n) => n.includes('.light.')) ?? group[0]!;
      const rest = group.filter((n) => n !== lead);
      lines.push(
        `<details open><summary>\`${plain(path)}\`: ${group.length} ${group.length === 1 ? 'picture' : 'pictures'} changed</summary>`,
        '',
        '| Picture | Before | After |',
        '| --- | --- | --- |',
        row(lead),
        '',
      );
      if (rest.length > 0) {
        lines.push(`<details><summary>${rest.length} more of this page</summary>`, '', '| Picture | Before | After |', '| --- | --- | --- |', ...rest.map(row), '', '</details>', '');
      }
      lines.push('</details>', '');
    }
  }
  if (fixed.length > 0) {
    lines.push('<details><summary>Problems this pull request fixes</summary>', '', ...fixed.map((x) => `- ${x}`), '', '</details>', '');
  }
  if (known.length > 0) {
    lines.push('<details><summary>Problems the base already has</summary>', '', ...known.map((x) => `- ${x}`), '', '</details>', '');
  }
  if (missing.length > 0) lines.push(...missing.map((x) => `- ${x}`), '');
  const same = names.filter((n) => !changed.includes(n));
  if (same.length > 0) {
    lines.push(`<details><summary>Unchanged (${same.length})</summary>`, '', same.map((n) => plain(n.replace(/\.png$/, ''))).join(', '), '', '</details>', '');
  }
  writeFileSync(join(out, 'report.md'), `${lines.join('\n')}\n`);
  writeFileSync(join(out, 'changed.txt'), changed.map((n) => `${n}\n`).join(''));
  writeFileSync(join(out, 'attach.txt'), attach.map((p) => `${p}\n`).join(''));
  console.log(`screens: ${changed.length} of ${names.length} pictures changed, ${fresh.length} new page problems, ${known.length} known`);
  return fresh.length > 0 ? 1 : 0;
}

process.exitCode = main();
