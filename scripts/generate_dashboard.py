#!/usr/bin/env python3
"""Generate a self-contained, searchable attack-surface dashboard."""
import argparse,json,os
from collections import Counter
from datetime import datetime,timezone
from html import escape
CSS="""
:root{color-scheme:dark;--bg:#0f1117;--panel:#171b26;--line:#2a3040;--text:#e8ebf3;--muted:#9ba4b8;--accent:#79aaff;--red:#ff7373;--amber:#ffc36a;--green:#67d99a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px system-ui,sans-serif}header{padding:22px 4vw;border-bottom:1px solid var(--line)}h1{font-size:22px;margin:0 0 6px}.muted{color:var(--muted)}main{max-width:1500px;margin:auto;padding:22px 4vw}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:18px}.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:15px}.num{font-size:26px;font-weight:700;color:var(--accent)}
.controls{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0}.controls input,.controls select{background:var(--panel);border:1px solid var(--line);color:var(--text);padding:10px;border-radius:7px;min-width:190px}
.table-wrap{overflow:auto;border:1px solid var(--line);border-radius:10px}table{border-collapse:collapse;width:100%;min-width:900px}th,td{text-align:left;padding:10px;border-bottom:1px solid var(--line);vertical-align:top}th{position:sticky;top:0;background:#202638;color:var(--muted)}tr:hover{background:#202638}.pill{padding:3px 7px;border-radius:5px;background:#29364d;font-size:12px}.high{color:var(--red)}.medium{color:var(--amber)}.low{color:var(--green)}button{background:#29364d;color:var(--text);border:1px solid var(--line);padding:9px 12px;border-radius:7px;cursor:pointer}footer{padding:24px 4vw;color:var(--muted);font-size:12px}
"""
SCRIPT="""
const assets=__ASSETS__;
const body=document.getElementById('assets');
function cell(row,value,cls){const td=document.createElement('td');td.textContent=value==null?'':String(value);if(cls)td.className=cls;row.appendChild(td);}
function render(){
 const q=document.getElementById('search').value.toLowerCase(),t=document.getElementById('type').value,r=document.getElementById('risk').value;
 const filtered=assets.filter(a=>{
  const score=Number(a.risk_score||0),hay=[a.type,a.value,a.source,(a.sources||[]).join(' '),(a.risk_reasons||[]).join(' ')].join(' ').toLowerCase();
  return (!q||hay.includes(q))&&(!t||a.type===t)&&(!r||(r==='high'?score>=70:r==='medium'?score>=40&&score<70:score<40));
 });
 body.replaceChildren();
 filtered.slice(0,2000).forEach(a=>{
  const tr=document.createElement('tr'),score=Number(a.risk_score||0),kind=score>=70?'high':score>=40?'medium':'low';
  cell(tr,a.type);cell(tr,a.value);cell(tr,score);cell(tr,a.confidence);
  const td=document.createElement('td'),span=document.createElement('span');span.className='pill '+kind;span.textContent=a.assessment||'review';td.appendChild(span);tr.appendChild(td);
  cell(tr,(a.sources||[a.source]).join(', '));cell(tr,(a.risk_reasons||[]).join('; '));body.appendChild(tr);
 });
 document.getElementById('count').textContent='Showing '+Math.min(filtered.length,2000)+' of '+assets.length+' assets';
}
['search','type','risk'].forEach(id=>document.getElementById(id).addEventListener('input',render));
document.getElementById('reset').addEventListener('click',()=>{['search','type','risk'].forEach(id=>document.getElementById(id).value='');render();});
render();
"""
def main():
 p=argparse.ArgumentParser(description="Render inventory dashboard HTML")
 p.add_argument("inventory");p.add_argument("--out",default="dashboard.html");args=p.parse_args()
 with open(args.inventory,encoding="utf-8") as f: inventory=json.load(f)
 assets=inventory.get("assets",[]);summary=inventory.get("risk_summary",{});types=Counter(a.get("type","unknown") for a in assets)
 options="".join("<option value=\"{}\">{} ({})</option>".format(escape(t,quote=True),escape(t),n) for t,n in sorted(types.items()))
 payload=json.dumps(assets,ensure_ascii=False).replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
 page="""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Attack Surface Dashboard</title><style>__CSS__</style></head><body>
<header><h1>Attack Surface Dashboard</h1><div class="muted">Target: __TARGET__ · Generated: __DATE__</div></header><main>
<section class="cards"><div class="card"><div class="num">__TOTAL__</div><div class="muted">Unique assets</div></div>
<div class="card"><div class="num">__HIGH__</div><div class="muted">High-priority review</div></div><div class="card"><div class="num">__MEDIUM__</div><div class="muted">Medium-priority review</div></div>
<div class="card"><div class="num">__LOW__</div><div class="muted">Low-confidence signals</div></div><div class="card"><div class="num">__TYPES__</div><div class="muted">Asset types</div></div></section>
<p class="muted">Risk values are heuristic triage indicators, not CVSS scores or confirmed vulnerabilities. Validate evidence before remediation.</p>
<div class="controls"><input id="search" type="search" placeholder="Search asset, source or evidence"><select id="type"><option value="">All asset types</option>__OPTIONS__</select><select id="risk"><option value="">All priorities</option><option value="high">High (70+)</option><option value="medium">Medium (40–69)</option><option value="low">Informational (0–39)</option></select><button id="reset">Reset filters</button></div>
<div class="muted" id="count" aria-live="polite"></div><div class="table-wrap"><table><thead><tr><th>Type</th><th>Asset</th><th>Risk</th><th>Confidence</th><th>Assessment</th><th>Sources</th><th>Rationale</th></tr></thead><tbody id="assets"></tbody></table></div>
</main><footer>Generated locally. Dashboard data is not sent to third parties.</footer><script>__SCRIPT__</script></body></html>"""
 values={"__CSS__":CSS,"__TARGET__":escape(str(inventory.get("target","unknown"))),"__DATE__":escape(str(inventory.get("generated_at",datetime.now(timezone.utc).isoformat()))),
 "__TOTAL__":str(len(assets)),"__HIGH__":str(summary.get("high_review",0)),"__MEDIUM__":str(summary.get("medium_review",0)),
 "__LOW__":str(summary.get("low_confidence_review",0)),"__TYPES__":str(len(types)),"__OPTIONS__":options,"__SCRIPT__":SCRIPT.replace("__ASSETS__",payload)}
 for key,value in values.items(): page=page.replace(key,value)
 os.makedirs(os.path.dirname(args.out) or ".",exist_ok=True)
 with open(args.out,"w",encoding="utf-8") as f:f.write(page)
 print("[+] Interactive dashboard written to {} ({} assets)".format(args.out,len(assets)))
if __name__=="__main__":main()
