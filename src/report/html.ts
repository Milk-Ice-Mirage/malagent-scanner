import type { Inventory } from '../inventory.js';
import type { Finding, Severity } from '../types.js';
import type { ScanResult } from '../engine.js';
import { getLocale, tr } from '../i18n/index.js';
import { grade } from '../score.js';
import { agentName, formatBytes } from '../rules/tools.js';
import { catLabel, gradeLabel, refsLine, sevLabel, statusTag } from './labels.js';
import { RISKY, behaviorLabel, getsLabel, instructionsCount, ownerLabel, runLabel, signerLabel, sortHooks, toolLines, whenLabel } from './inventory.js';

/**
 * The HTML report malax writes after each scan: one self-contained page (no scripts from
 * the network, no fonts, no images) with the score, the risks, and the inventory.
 * Secrets in it are masked like everywhere else.
 */

const esc = (s: unknown) => String(s).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]!);

/** Hook owners in stacking order; colors are the first four categorical slots, validated adjacent in this order. */
export const OWNERS = ['user', 'managed', 'plugin', 'tool'] as const;
export type OwnerKey = (typeof OWNERS)[number];
const OWNER_EN: Record<OwnerKey, string> = { user: 'you', managed: 'your organization', plugin: 'plugins', tool: 'add-ons' };
export const ownerKeyLabel = (k: OwnerKey) => tr(`report.owner.${k}`, OWNER_EN[k]);

const SEV_ICON: Record<Severity, string> = { high: '▲', medium: '◆', low: '●' };

function hookBars(inv: Inventory): string {
  const max = Math.max(1, ...inv.agents.map((a) => a.hooks));
  const rows = inv.agents
    .filter((a) => a.hooks > 0)
    .map((a) => {
      const segs = OWNERS.filter((k) => a.owners[k] > 0)
        .map((k) => {
          const tip = `${a.name} · ${ownerKeyLabel(k)}: ${a.owners[k]}`;
          return `<span class="seg s-${k}" style="flex:${a.owners[k]}" title="${esc(tip)}" data-tip="${esc(tip)}"></span>`;
        })
        .join('');
      const nums = OWNERS.map((k) => `<td class="num">${a.owners[k] || '<span class="muted">—</span>'}</td>`).join('');
      return `<tr><th scope="row">${esc(a.name)}</th><td class="num strong">${a.hooks}</td><td class="barcell"><div class="bar" style="width:${((a.hooks / max) * 100).toFixed(1)}%">${segs}</div></td>${nums}</tr>`;
    })
    .join('');
  const legend = OWNERS.map((k) => `<span class="key"><i class="sw s-${k}"></i>${esc(ownerKeyLabel(k))}</span>`).join('');
  return `<div class="legend">${legend}</div>
<table class="hooks"><thead><tr><th></th><th class="num">${esc(tr('report.total', 'Total'))}</th><th></th>${OWNERS.map((k) => `<th class="num">${esc(ownerKeyLabel(k))}</th>`).join('')}</tr></thead><tbody>${rows}</tbody></table>`;
}

function tile(label: string, value: string | number, note?: string, cls = ''): string {
  return `<div class="tile ${cls}"><div class="tlabel">${esc(label)}</div><div class="tvalue">${esc(value)}</div>${note ? `<div class="tnote">${esc(note)}</div>` : ''}</div>`;
}

/** One finding location inside a rule group. */
function findingItem(f: Finding): string {
  const tag = statusTag(f);
  const muted = f.status === 'accepted' || f.status === 'ignored';
  return `<li class="${muted ? 'dim' : ''}"><div class="loc" title="${esc(f.location)}">${esc(f.location)}${f.occurrences > 1 ? ` <span class="muted">×${f.occurrences}</span>` : ''}${tag ? ` <span class="tag tag-${f.status}">${esc(tag)}</span>` : ''}</div>${f.evidence ? `<code class="ev" title="${esc(f.evidence)}">${esc(f.evidence)}</code>` : ''}${f.statusReason ? `<div class="muted small">${esc(f.statusReason)}</div>` : ''}<div class="muted small id">${esc(f.id)}</div></li>`;
}

/** Findings of one rule and title, shown as one row that opens to its locations, why and fix. */
function findingGroup(fs: Finding[]): string {
  const f = fs[0]!;
  const n = fs.length;
  return `<details class="f" data-sev="${f.severity}"><summary>
<span class="sev sev-${f.severity}">${SEV_ICON[f.severity]} ${esc(sevLabel(f.severity))}</span><span class="cat">${esc(catLabel(f.category))}</span>
<span class="ftitle">${esc(f.title)}</span><span class="count">${esc(n === 1 ? tr('report.place', '1 place') : tr('report.places', '{count} places', { count: n }))}</span></summary>
<div class="fbody"><p>${esc(f.why)}</p><p><b>${esc(tr('ui.fix', 'Fix'))}</b> ${esc(f.fix)}</p><p class="muted small">${esc([f.rule, refsLine(f.refs)].filter(Boolean).join(' · '))}</p><ul class="locs">${fs.map(findingItem).join('')}</ul></div></details>`;
}

function localTime(iso: string): string {
  const d = new Date(iso);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

function findingsSection(active: Finding[]): string {
  if (!active.length) return `<p>${esc(tr('ui.noFindings', 'No findings.'))}</p>`;
  const sevs = (['high', 'medium', 'low'] as Severity[]).filter((s) => active.some((f) => f.severity === s));
  const buttons = [`<button class="on" data-filter="all">${esc(tr('report.filter.all', 'All'))} <span>${active.length}</span></button>`, ...sevs.map((s) => `<button data-filter="${s}">${SEV_ICON[s]} ${esc(sevLabel(s))} <span>${active.filter((f) => f.severity === s).length}</span></button>`)].join('');
  const groups = new Map<string, Finding[]>();
  for (const f of active) {
    const k = `${f.severity}\0${f.rule}\0${f.title}`;
    groups.set(k, [...(groups.get(k) ?? []), f]);
  }
  return `<div class="filters" role="group">${buttons}</div><div class="flist">${[...groups.values()].map(findingGroup).join('')}</div>`;
}

export function renderHtmlReport(result: ScanResult, inv: Inventory, home: string): string {
  // Paths show ~ for your home folder, as everywhere else in malax.
  return renderPage(result, inv, home).split(`${home}/`).join('~/');
}

function renderPage(result: ScanResult, inv: Inventory, home: string): string {
  const g = grade(result.score);
  const active = result.findings.filter((f) => f.status !== 'ignored');
  const bySev = (s: Severity) => active.filter((f) => f.severity === s && f.status !== 'accepted').length;
  const hooks = inv.agents.reduce((n, a) => n + a.hooks, 0);
  const agents = result.agents.filter((a) => a.kind !== 'tool').map((a) => a.name).join(', ');
  const tools = result.agents.filter((a) => a.kind === 'tool').map((a) => a.name).join(', ');
  const date = localTime(inv.generatedAt);

  const hookSections = inv.agents
    .map((a) => {
      const hs = sortHooks(inv.hooks.filter((h) => h.agent === a.id));
      if (!hs.length) return '';
      const items = hs
        .map((h) => {
          const does = [...h.does.map((b) => `<span class="pill${RISKY.includes(b) ? ' risky' : ''}">${esc(behaviorLabel(b))}</span>`)].join('');
          const runs = h.runs.map((r) => `<div class="run">${esc(runLabel(r))}</div>`).join('');
          return `<li class="hook"><div class="hhead"><span class="who"><i class="chip s-${h.owner.type}"></i>${esc(ownerLabel(h.owner))}</span><span class="when">${esc(whenLabel(h))}</span></div>
<div class="gets">${esc(getsLabel(h))}</div><code class="cmd" title="${esc(h.command)}">${esc(h.command)}</code>${does ? `<div class="pills">${does}</div>` : ''}${runs}</li>`;
        })
        .join('');
      return `<h3>${esc(a.name)} <span class="muted">${a.hooks}</span></h3><ul class="hooks-list">${items}</ul>`;
    })
    .join('');

  const boxes = inv.blackBoxes.length
    ? `<section><h2>${esc(tr('inv.boxes.title', 'Black boxes: compiled programs your agents run on their own'))}</h2><div class="scroll"><table class="detail"><thead><tr><th>${esc(tr('inv.md.program', 'Program'))}</th><th>${esc(tr('inv.md.signer', 'Signature'))}</th><th>${esc(tr('inv.md.hooks', 'Hooked into'))}</th></tr></thead><tbody>${inv.blackBoxes
        .map((b) => `<tr><td><code>${esc(b.path.startsWith(home) ? `~${b.path.slice(home.length)}` : b.path)}</code><div class="muted small">${esc(formatBytes(b.bytes))}</div></td><td class="${b.signer?.status !== 'signed' ? 'risky' : ''}">${esc(signerLabel(b.signer))}</td><td>${b.uses.map((u) => esc(tr('inv.boxes.use', '{agent}: {count} events ({owner})', { agent: agentName(u.agent), count: u.events, owner: ownerLabel(u.owner) }))).join('<br>')}</td></tr>`)
        .join('')}</tbody></table></div></section>`
    : '';

  const addOns = inv.tools.length
    ? `<section><h2>${esc(tr('inv.tools.title', 'Add-ons that plug into your agents'))}</h2>${inv.tools
        .map((t) => `<h3>${esc(t.name)}${t.version ? ` <span class="muted">${esc(t.version)}</span>` : ''}</h3><p class="muted"><code>${esc(t.home)}</code>${t.homepage ? ` · ${esc(t.homepage)}` : ''}</p><table class="kv"><tbody>${toolLines(t, home).map(([k, v]) => `<tr><th scope="row">${esc(k)}</th><td>${esc(v)}</td></tr>`).join('')}</tbody></table>`)
        .join('')}</section>`
    : '';

  const summary = inv.agents
    .map((a) => `<tr><th scope="row">${esc(a.name)}</th><td class="num">${a.mcpServers.total}</td><td class="num">${a.plugins}</td><td class="num">${instructionsCount(a.instructions)}</td><td class="num">${esc(tr('inv.traces', '{files} files, {size}', { files: a.traces.files, size: formatBytes(a.traces.bytes) }))}</td></tr>`)
    .join('');

  return `<!DOCTYPE html>
<html lang="${getLocale() === 'zh-CN' ? 'zh-CN' : 'en'}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(tr('report.title', 'malax report'))} · ${esc(date)}</title>
<style>
:root{color-scheme:light;--page:#f9f9f9;--surface:#ffffff;--ink:#191919;--ink2:#666666;--grid:#e7e7e7;--base:#c2c2c2;--ring:rgba(11,11,11,.10);
--s-user:#257de0;--s-managed:#f47230;--s-plugin:#00b894;--s-tool:#f2a600;--crit:#dc3c3d;--serious:#f18a59;--warn:#fbb315;--good:#006c10;--code:#f3f3f3}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--page:#0b0b0b;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;--grid:#303030;--base:#474747;--ring:rgba(255,255,255,.10);
--s-user:#338ced;--s-managed:#e76624;--s-plugin:#00a888;--s-tool:#d28e05;--good:#53c556;--code:#222}}
*{box-sizing:border-box}body{margin:0;background:var(--page);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Noto Sans SC",sans-serif}
main{max-width:1080px;margin:0 auto;padding:32px 24px 64px}
header h1{font-size:22px;margin:0 0 4px}header p{margin:0;color:var(--ink2)}
section{background:var(--surface);border:1px solid var(--ring);border-radius:12px;padding:20px 22px;margin-top:20px}
h2{font-size:16px;margin:0 0 14px}h3{font-size:14px;margin:18px 0 8px}
.muted{color:var(--ink2)}.small{font-size:12px}.strong{font-weight:600}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:20px}
.tile{background:var(--surface);border:1px solid var(--ring);border-radius:12px;padding:14px 16px}
.tlabel{color:var(--ink2);font-size:12px}.tvalue{font-size:26px;font-weight:600;margin-top:2px}.tnote{color:var(--ink2);font-size:12px}
.grade-risk .tvalue{color:var(--crit)}.grade-attention .tvalue{color:var(--serious)}.grade-good .tvalue{color:var(--good)}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:7px 8px;vertical-align:top;border-bottom:1px solid var(--grid)}
thead th{color:var(--ink2);font-weight:500;font-size:12px;border-bottom:1px solid var(--base)}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.hooks th[scope=row]{white-space:nowrap;font-weight:500}.barcell{width:46%}
.bar{display:flex;gap:2px;height:14px}.seg{display:block;min-width:3px;height:14px}.seg:first-child{border-radius:4px 0 0 4px}.seg:last-child{border-radius:0 4px 4px 0}.seg:only-child{border-radius:4px}
.seg:hover{filter:brightness(1.15)}
.s-user{background:var(--s-user)}.s-managed{background:var(--s-managed)}.s-plugin{background:var(--s-plugin)}.s-tool{background:var(--s-tool)}
.legend{display:flex;gap:16px;flex-wrap:wrap;color:var(--ink2);font-size:12px;margin-bottom:6px}.key{display:inline-flex;align-items:center;gap:6px}
.sw{display:inline-block;width:10px;height:10px;border-radius:3px}.chip{display:inline-block;width:8px;height:8px;border-radius:2px;margin-right:6px}
code{font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--code);padding:1px 5px;border-radius:4px;word-break:break-all}
.detail td code{display:inline-block;max-width:420px}.scroll{overflow-x:auto}
.risky{color:var(--crit);font-weight:600}
.hooks-list{list-style:none;margin:0;padding:0}.hook{padding:10px 0;border-top:1px solid var(--grid);min-width:0}
.hhead{display:flex;gap:14px;align-items:baseline;flex-wrap:wrap}.who{white-space:nowrap;font-weight:500}.when{color:var(--ink)}
.gets{color:var(--ink2);font-size:12px;margin:2px 0 4px}
.cmd{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;word-break:normal;max-width:100%;width:fit-content}
.pills{display:flex;gap:6px;flex-wrap:wrap;margin-top:6px}.pill{font-size:12px;border:1px solid var(--ring);border-radius:999px;padding:0 8px}.pill.risky{border-color:currentColor}
.run{color:var(--ink2);font-size:12px;margin-top:4px}
.sev{white-space:nowrap;font-weight:600}.sev-high{color:var(--crit)}.sev-medium{color:var(--serious)}.sev-low{color:var(--ink2)}
.ftitle{font-weight:500}.loc{color:var(--ink2);font-size:12px;word-break:break-all;margin:2px 0}
details.f{border-bottom:1px solid var(--grid)}details.f>summary{list-style:none;cursor:pointer;display:grid;grid-template-columns:72px 52px minmax(0,1fr) auto;column-gap:10px;padding:9px 4px;align-items:baseline}
details.f>summary::-webkit-details-marker{display:none}details.f>summary:hover{background:var(--code)}details.f[open]>summary{background:var(--code)}
details.f .cat{color:var(--ink2);font-size:12px}.count{color:var(--ink2);font-size:12px;white-space:nowrap}
.fbody{padding:4px 4px 12px 134px}.fbody p{margin:6px 0}
.locs{list-style:none;margin:8px 0 0;padding:0}.locs li{padding:6px 0;border-top:1px dashed var(--grid);min-width:0}
.locs .loc{font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;word-break:normal}
.locs .ev{display:block;max-width:100%;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;word-break:normal;margin-top:3px;width:fit-content}
.locs .id{font-size:11px}li.dim{opacity:.55}
.filters{display:flex;gap:8px;margin-bottom:8px;flex-wrap:wrap}.filters button{font:inherit;font-size:12px;border:1px solid var(--ring);background:var(--surface);color:var(--ink);border-radius:999px;padding:3px 10px;cursor:pointer}
.filters button span{color:var(--ink2)}.filters button.on{background:var(--ink);color:var(--surface)}.filters button.on span{color:inherit;opacity:.7}
.tag{font-size:11px;border:1px solid var(--ring);border-radius:999px;padding:0 7px;color:var(--ink2)}.tag-new{color:var(--good);border-color:currentColor}
tr.dim td,details.dim>summary{opacity:.55}.kv th{width:200px;color:var(--ink2);font-weight:500}
#tip{position:fixed;pointer-events:none;background:var(--ink);color:var(--surface);font-size:12px;padding:4px 8px;border-radius:6px;display:none}
footer{color:var(--ink2);font-size:12px;margin-top:24px}
</style>
</head>
<body>
<main>
<header>
<h1>🌶️ ${esc(tr('report.title', 'malax report'))}</h1>
<p>${esc(date)} · ${esc(tr('ui.agents', 'Agents'))}: ${esc(agents || tr('ui.noneFound', 'none found'))}${tools ? ` · ${esc(tr('ui.addons', 'Add-ons'))}: ${esc(tools)}` : ''}</p>
</header>

<div class="tiles">
${tile(tr('ui.score', 'Score'), `${result.score} / 100`, gradeLabel(g), `grade-${g}`)}
${tile(sevLabel('high'), bySev('high'), tr('report.open', 'open findings'))}
${tile(sevLabel('medium'), bySev('medium'), tr('report.open', 'open findings'))}
${tile(sevLabel('low'), bySev('low'), tr('report.open', 'open findings'))}
${tile('Hooks', hooks, inv.agents.filter((a) => a.hooks > 0).length === 1 ? tr('report.agent', 'in 1 agent') : tr('report.agents', 'in {count} agents', { count: inv.agents.filter((a) => a.hooks > 0).length }))}
${tile(tr('report.boxes', 'Black boxes'), inv.blackBoxes.length, tr('report.boxesNote', 'compiled, not readable'))}
</div>

<section>
<h2>${esc(tr('report.hooks.title', 'Who installed your hooks'))}</h2>
${hookBars(inv)}
<p class="muted small">${esc(tr('report.hooks.note', 'A hook runs on its own on agent events. Those on UserPromptSubmit, PreToolUse and PostToolUse receive your messages and every tool call, inputs and outputs included.'))}</p>
</section>

${boxes}

<section>
<h2>${esc(tr('report.findings', 'Findings'))} <span class="muted">${active.length}</span></h2>
${findingsSection(active)}
</section>

<section>
<h2>${esc(tr('inv.hooks.title', 'What the hooks do'))}</h2>
${hookSections || `<p class="muted">—</p>`}
</section>

${addOns}

<section>
<h2>${esc(tr('report.agentsTitle', 'Everything else in your agents'))}</h2>
<table class="hooks"><thead><tr><th></th><th class="num">${esc(tr('inv.col.mcp', 'MCP servers'))}</th><th class="num">${esc(tr('inv.col.plugins', 'Plugins'))}</th><th class="num">${esc(tr('inv.col.instructions', 'Skills & commands'))}</th><th class="num">${esc(tr('inv.col.traces', 'Traces'))}</th></tr></thead><tbody>${summary}</tbody></table>
</section>

<footer>${esc(tr('report.footer', 'Generated by malax, locally. Read-only: nothing was run or sent anywhere, and secrets are masked.'))}</footer>
</main>
<div id="tip" role="tooltip"></div>
<script>
const tip=document.getElementById('tip');
document.querySelectorAll('[data-tip]').forEach(el=>{el.removeAttribute('title');
el.addEventListener('mousemove',e=>{tip.textContent=el.dataset.tip;tip.style.display='block';tip.style.left=(e.clientX+12)+'px';tip.style.top=(e.clientY+12)+'px'});
el.addEventListener('mouseleave',()=>{tip.style.display='none'})});
document.querySelectorAll('.filters button').forEach(b=>b.addEventListener('click',()=>{
document.querySelectorAll('.filters button').forEach(x=>x.classList.toggle('on',x===b));
document.querySelectorAll('details.f').forEach(d=>{d.hidden=b.dataset.filter!=='all'&&d.dataset.sev!==b.dataset.filter})}));
</script>
</body>
</html>
`;
}
