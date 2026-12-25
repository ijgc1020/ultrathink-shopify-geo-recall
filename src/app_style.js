export const appStyle = `
:root {
  color-scheme:dark; --ink:#f2f6f4; --paper:#101615; --sheet:#171e1c; --well:#0b100f;
  --line:#313d39; --rim:#75857f; --muted:#b1bfba; --accent:#6ce2b4; --text:#09251c;
  --warn:#f7c785; --err:#ffb7af; --edge:24px; --ease:cubic-bezier(.2,.7,.2,1);
}
@supports(color:oklch(0.8 0.1 165)) { :root{--accent:oklch(0.835 0.129 165)} }
* {box-sizing:border-box}
[hidden] {display:none!important}
html {scroll-behavior:smooth;scroll-padding-top:24px}
body {margin:0;background:var(--paper);color:var(--ink);font:400 15px/1.55 "Segoe UI",system-ui,sans-serif;-webkit-font-smoothing:antialiased;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
a {color:var(--accent);text-decoration:underline;text-underline-offset:4px}
a:hover {color:var(--ink)}
button,a,summary,input {transition:background-color .16s var(--ease),color .16s var(--ease),border-color .16s var(--ease),transform .16s var(--ease)}
:focus-visible {outline:3px solid var(--accent);outline-offset:4px}
h1,h2,h3,p,pre {margin:0}
h1,h2,h3 {font-weight:600;text-wrap:balance;line-height:1.15}
h1 {font-size:clamp(36px,5.2vw,56px);letter-spacing:-.045em}
h2 {font-size:24px;letter-spacing:-.024em}
h3 {font-size:18px;letter-spacing:-.015em}
p {text-wrap:pretty}
strong,b {font-weight:600}
code,.number {font-family:"Cascadia Mono",Consolas,monospace;font-size:.96em}
small,.small {font-size:13px;color:var(--muted)}
.ico,.ico-xs,.ico-lg {display:inline-block;width:18px;height:18px;flex:none;vertical-align:middle;fill:none;stroke:currentColor;stroke-width:1.75;stroke-linecap:round;stroke-linejoin:round}
.ico-xs {width:16px;height:16px}
.ico-lg {width:28px;height:28px}
.skip {position:absolute;left:-9999px;top:auto;width:1px;height:1px;overflow:hidden}
.skip:focus {position:fixed;left:16px;top:16px;z-index:80;width:auto;height:auto;overflow:visible;padding:12px 16px;border-radius:8px;background:var(--accent);color:var(--text);font-weight:600;text-decoration:none}
.wrap {max-width:960px;width:calc(100% - 2 * var(--edge));margin:auto;padding:max(20px,env(safe-area-inset-top)) 0 max(24px,env(safe-area-inset-bottom))}
.row,.bar,.group,.btn,.link,.session,.badge,.brand,.inline-notice {display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.bar {gap:16px;justify-content:space-between}
.group {gap:16px}
.header,.foot {font-size:14px}
.header {border-bottom:1px solid var(--line);padding-bottom:16px}
.header a,.foot a {display:inline-flex;align-items:center;min-height:36px;color:var(--muted);text-decoration:none}
.header a:hover,.foot a:hover {color:var(--accent)}
.brand {font-size:17px;font-weight:600;letter-spacing:-.02em;flex-wrap:nowrap}
.brand svg {color:var(--accent)}
.brand small {padding-left:12px;border-left:1px solid var(--line);font-weight:400;letter-spacing:0;margin-left:4px}
.session {font-size:13px;color:var(--muted)}
.hero {display:grid;grid-template-columns:1fr 29%;align-items:center;gap:32px;padding:24px 0}
.hero p {color:var(--muted);font-size:clamp(16px,1.85vw,18px);max-width:54ch;line-height:1.55;margin-top:16px}
.hero-actions {margin-top:20px;gap:12px}
.hero .art {display:block;max-width:100%;height:auto;justify-self:center;overflow:visible}
.beam {transform:translateY(var(--scan-y,0px));transition:transform .24s var(--ease)}
.plate {transform:translateY(var(--lift,0px));transition:transform .2s var(--ease)}
.panel {background:var(--sheet);border:1px solid var(--line);border-radius:16px;padding:28px}
.scan label {display:block;font-weight:600;font-size:16px;margin-bottom:12px}
.scan-controls {display:grid;grid-template-columns:minmax(0,1fr) auto;gap:12px}
.input-wrap {display:flex;align-items:center;position:relative}
.input-wrap svg {position:absolute;left:16px;color:var(--muted);pointer-events:none}
input,.btn {font:inherit;min-height:48px;padding:12px 20px;border:1px solid var(--rim);border-radius:8px}
input {background:var(--well);color:var(--ink);font-size:16px;width:100%;min-width:0;padding-left:48px}
input::placeholder {color:#a4b3ac;opacity:1}
input[aria-invalid="true"] {border-color:var(--err)}
input[readonly] {color:var(--muted)}
.btn,.link,summary,button {cursor:pointer}
.btn,.link {font-weight:600;text-decoration:none;line-height:1.35;justify-content:center}
.btn {color:var(--ink);background:transparent;font-size:14px}
.btn:hover,.btn:focus-visible {background:#293732;border-color:var(--ink);color:var(--ink)}
.primary {background:var(--accent);border-color:var(--accent);color:var(--text);min-width:168px}
.primary:hover,.primary:focus-visible {background:#95efcd;border-color:#95efcd;color:var(--text)}
.link {background:none;border:none;color:var(--accent);font-size:14px;padding:8px 0;min-height:40px;text-align:left}
.link:hover {color:var(--ink)}
.link:hover svg,.primary:hover svg {transform:translateX(2px)}
.link svg,.primary svg {transition:transform .16s var(--ease)}
button:active,.btn:active {transform:scale(.98)}
button:disabled {cursor:progress;opacity:.75}
.btn-sm {min-height:40px;padding:8px 12px;font-size:14px}
dialog {color:var(--ink);background:var(--sheet);border:1px solid var(--rim);border-radius:16px;max-width:min(460px,calc(100% - 32px));padding:24px}
dialog[open] {animation:enter .18s var(--ease)}
dialog::backdrop {background:#040807bd}
dialog p {margin:12px 0 20px;color:var(--muted)}
dialog input {margin:8px 0 20px;padding-left:12px}
dialog .bar {gap:8px;flex-wrap:wrap}
dialog .btn {min-width:0;flex:auto}
.inline-notice:not(:empty) {padding-top:12px}
.hint {margin-top:8px}
.err-msg {color:var(--err);font-size:14px;margin-top:8px}
.err-msg:empty {display:none}
.rail {display:flex;margin-top:20px;gap:20px;align-items:center;justify-content:space-between;border-top:1px solid var(--line);padding-top:16px}
.rail p {font-size:14px;color:var(--muted)}
.rail .link {flex:none}
#csvReview {margin-top:4px}
#csvReview p {line-height:1.5;max-width:70ch}
#csvReview p + p {margin-top:6px}
#chooseCsv,.recovery {margin-top:14px}
#chooseCsv {max-width:100%;white-space:normal}
.recovery a {text-align:center}
.sources {display:flex;gap:12px;align-items:center}
.sources svg {color:var(--accent)}
.report {margin-top:24px;animation:enter .28s var(--ease)}
.report-top {margin-bottom:16px}
.report-top h2 {margin:4px 0}
.report-top .small,.hint {color:var(--muted);font-size:14px}
.kpi {display:grid;grid-template-columns:repeat(4,minmax(0,1fr));border-block:1px solid var(--line);margin:20px 0}
.cell {min-width:0;padding:20px 12px}
.cell:first-child {padding-left:0}
.cell strong {display:block;font-size:30px;line-height:1.2;letter-spacing:-.03em;margin-top:4px}
.number {font-size:14px;color:var(--muted)}
.meter {display:block;height:10px;background:repeating-linear-gradient(to right,var(--line) 0 3px,transparent 3px 6px);margin-top:8px;max-width:144px}
.meter i {display:block;height:100%;width:var(--percentage);background:repeating-linear-gradient(to right,var(--accent) 0 3px,transparent 3px 6px);transform-origin:left;animation:score .4s var(--ease)}
.good,.active .badge {color:var(--accent)}
.warn {color:var(--warn)}
.note,.alert {padding:16px 20px;background:var(--well);border-radius:8px;font-size:14px}
.note {margin-top:16px;border-left:3px solid var(--accent)}
.note.caution {border-color:var(--warn)}
.note.problem {border-color:var(--err)}
.note p,.alert p {margin-top:4px;color:var(--muted)}
.install-card {display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-top:20px;padding:18px 20px;background:var(--well);border:1px solid var(--line);border-left:3px solid var(--accent);border-radius:10px}
.install-card strong {display:flex;align-items:center;gap:8px;font-size:15px}
.install-card strong svg {color:var(--accent)}
.install-card p {margin-top:4px;font-size:14px;color:var(--muted);max-width:56ch}
.alert {margin-top:8px}
.alert strong {font-size:16px}
.alert a {display:inline-flex;align-items:center;gap:4px;min-height:32px;margin-top:4px}
details {border-bottom:1px solid var(--line);font-size:14px}
summary {font-size:15px;font-weight:600;display:flex;justify-content:space-between;align-items:center;gap:8px;padding:16px 0;list-style:none}
summary::-webkit-details-marker {display:none}
summary:after {content:"+";color:var(--muted);font-size:20px;line-height:1}
details[open] summary:after {content:"−"}
summary:hover,summary:hover:after {color:var(--accent)}
details[open] > div {animation:enter .2s var(--ease);padding-bottom:20px}
table {border-collapse:collapse;width:100%;font-size:14px}
th,td {font-weight:400;padding:8px;text-align:right;border-top:1px solid var(--line)}
th {font-size:13px;color:var(--muted)}
th,td:not(:first-child) {overflow-wrap:normal}
:is(th,td):first-child {text-align:left;padding-left:0}
:is(th,td):last-child {padding-right:0}
tr:hover td {background:rgba(255,255,255,.035)}
.table {max-height:320px;overflow:auto;scrollbar-color:var(--rim) var(--sheet)}
.table thead {position:sticky;top:0;background:var(--sheet);z-index:1}
.coverage-label {display:none}
.coverage-table {overflow-wrap:normal}
.guidance {padding-left:20px;margin:8px 0;color:var(--muted)}
.guidance li+li {margin-top:8px}
.index-box {margin-top:24px}
.index-box p {font-size:14px;color:var(--muted);margin:8px 0 12px}
pre {border-radius:8px;background:var(--well);padding:16px;max-height:240px;overflow:auto;color:#d7e3dd;font:14px/1.6 "Cascadia Mono",Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.pages {margin-top:20px}
.pages a {display:inline-flex;align-items:center;min-height:36px}
.skel-wrap {padding:24px 0 4px}
.skel {background:var(--line);display:block;height:12px;margin-top:16px;border-radius:4px}
.skel:last-child {width:60%}
.spin {animation:turn .85s linear infinite}
.billing {padding:40px 0}
.plan-summary {font-size:14px;color:var(--muted);margin-top:8px}
.plans {display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:32px;margin-top:24px}
.plan {display:flex;flex-direction:column;gap:12px;border-top:1px solid var(--line);padding:20px 0 0}
.plan.active {border-color:var(--accent)}
.badge {color:var(--muted);font-size:13px}
.price {font-size:28px;letter-spacing:-.02em;font-weight:600}
.price small {font-weight:400;letter-spacing:0}
.plan ul {list-style:none;margin:0;padding:0;font-size:14px;color:var(--muted);flex:1}
.plan li {display:flex;gap:8px;align-items:flex-start;margin-bottom:8px}
.plan li svg {color:var(--accent);margin-top:4px}
.plan .btn {align-self:flex-start}
.billing-direct {margin-top:16px;font-size:14px;color:var(--muted)}
.dialog-alt {margin-top:14px;padding-top:12px;border-top:1px solid var(--line)}
.foot {padding-top:20px;border-top:1px solid var(--line);color:var(--muted)}
.toast {position:fixed;z-index:60;left:50%;bottom:max(24px,env(safe-area-inset-bottom));display:flex;align-items:center;gap:8px;padding:12px 16px;max-width:min(440px,calc(100% - 32px));width:max-content;border-radius:8px;border:1px solid var(--rim);background:var(--paper);box-shadow:0 8px 36px #0006;opacity:0;transform:translate(-50%,8px);pointer-events:none;transition:opacity .18s var(--ease),transform .18s var(--ease);font-size:14px}
.toast.show {opacity:1;transform:translate(-50%,0)}
.toast.ok svg {color:var(--accent)}
.toast.error svg {color:var(--err)}
@keyframes enter {from {opacity:.25;transform:translateY(4px)}}
@keyframes score {from {transform:scaleX(0)}}
@keyframes turn {to {transform:rotate(360deg)}}
@media (max-width: 760px) {
 .hero {gap:16px;padding:32px 0}
 .hero p {font-size:16px;margin-top:12px}
 .panel {padding:20px}
 .plans {gap:20px}
 .brand small {display:none}
 .cell {padding:16px 4px}
 .cell strong {font-size:24px}
 .primary {min-width:144px}
}
@media (max-width: 560px) {
 :root {--edge:16px}
 .header,.header .group {gap:8px}
 .brand {font-size:16px}
 .session {font-size:12px;max-width:100%}
 .session svg {display:none}
 .hero {grid-template-columns:1fr auto;gap:8px 4px;padding:20px 0 24px}
 .hero-copy {display:contents}
 .hero h1 {font-size:clamp(28px,8vw,40px);line-height:1.08}
 .hero p {grid-column:1 / -1;grid-row:2;font-size:15px;margin-top:0}
 .hero .art {width:clamp(80px,23vw,112px);grid-area:1/2}
 .hero-actions {grid-column:1 / -1;grid-row:3;margin-top:8px}
 .hero-actions .btn {flex:1 1 220px}
 .panel {padding:16px;border-radius:12px}
 .scan-controls,.plans {grid-template-columns:1fr}
 .scan-controls .btn {width:100%}
 input {padding-right:8px}
 .rail {flex-direction:column;align-items:flex-start;gap:8px;margin-top:16px}
 .rail p {font-size:13px}
 .sources {gap:8px;align-items:flex-start}
 .sources svg {margin-top:4px}
 .kpi {grid-template-columns:repeat(2,minmax(0,1fr));gap:16px 12px;padding:16px 0}
 .cell {padding:0}
 .cell strong {font-size:24px}
 h2 {font-size:21px}
 .bar {gap:12px}
 .note,.alert {padding:12px}
 .install-card {padding:14px}
 .install-card .row {width:100%}
 .install-card .btn {flex:1 1 200px}
 .number,th,td {font-size:13px}
 th,td {padding:8px 4px}
 .coverage-table {max-height:none}
 .coverage-table :is(table,tbody) {display:block}
 .coverage-table thead {position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
 .coverage-table tr {display:grid;grid-template-columns:1fr 1fr;gap:6px 12px;padding:12px 0;border-top:1px solid var(--line)}
 .coverage-table td {text-align:left;padding:0;border:0}
 .coverage-table td:first-child,.coverage-table td:last-child {grid-column:1/-1}
 .coverage-table td:first-child {font-size:15px;font-weight:600}
 .coverage-label {display:block;color:var(--muted)}
 .coverage-table td:last-child .coverage-label {display:inline-block;margin-right:8px}
 .billing {padding:28px 0}
 .plan .btn {align-self:stretch}
 .btn-sm,.link {min-height:44px}
 .header a,.foot a,.alert a,.pages a {display:inline-flex;align-items:center;min-height:44px}
 .toast {bottom:max(16px,env(safe-area-inset-bottom))}
}
@media (max-width:380px) {
 .header .group {width:100%;justify-content:space-between}
 dialog {padding:16px}
 .hero h1 {font-size:28px}
 .hero .art {width:72px}
 .btn {padding-inline:12px}
 .table {font-size:12px}
}
@media (prefers-reduced-motion: reduce) {
 html {scroll-behavior:auto}
 *,*::before,*::after {animation:none!important;transition:none!important}
 .plate,.beam,.btn:active,.link:hover svg,.primary:hover svg {transform:none}
}
`;
