#!/usr/bin/env python3
"""Create portable executive and technical report exports from normalized inventory."""
import argparse,csv,json
from pathlib import Path
from datetime import datetime,timezone
def main():
    p=argparse.ArgumentParser(description="Export executive and technical security summaries.")
    p.add_argument("inventory"); p.add_argument("--out-dir",default="reports"); a=p.parse_args()
    data=json.loads(Path(a.inventory).read_text(encoding="utf-8")); assets=data.get("assets",[]); out=Path(a.out_dir); out.mkdir(parents=True,exist_ok=True)
    high=[x for x in assets if int(x.get("risk_score",0))>=70]; medium=[x for x in assets if 40<=int(x.get("risk_score",0))<70]
    lines=["# Executive Attack-Surface Summary","",f"- **Target:** {data.get('target') or 'Not specified'}",f"- **Generated:** {data.get('generated_at') or datetime.now(timezone.utc).isoformat()}",f"- **Unique assets:** {len(assets)}",f"- **High-priority review items:** {len(high)}",f"- **Medium-priority review items:** {len(medium)}","- **Confirmed vulnerabilities:** 0 (scores are heuristic, not validation)","","## Recommended management actions","","1. Validate high-priority signals with asset owners and independent evidence.","2. Assign accountable owners and remediation dates to verified issues.","3. Review low-confidence candidates before creating remediation tickets.","4. Repeat scans on a defined cadence and compare scan history.","","## Highest-priority review candidates",""]
    lines += [f"- **{x.get('type')} — {x.get('value')}** (score {x.get('risk_score')}, confidence {x.get('confidence')}): {'; '.join(x.get('risk_reasons',[]))}" for x in high[:25]] or ["- No high-priority heuristic review candidates were identified."]
    lines += ["","> Scores are triage heuristics, not CVSS or proof of exploitability. Human validation is required.",""]
    (out/"executive-summary.md").write_text("\n".join(lines),encoding="utf-8")
    (out/"technical-inventory.json").write_text(json.dumps(data,indent=2,ensure_ascii=False),encoding="utf-8")
    fields=["type","value","sources","risk_score","confidence","assessment","risk_reasons","detail"]
    with (out/"technical-inventory.csv").open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader()
        for x in assets: w.writerow({k:json.dumps(x.get(k),ensure_ascii=False) if isinstance(x.get(k),(dict,list)) else x.get(k,"") for k in fields})
    print(f"[+] Executive and technical exports written to {out}")
if __name__=="__main__": main()
