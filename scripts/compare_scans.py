#!/usr/bin/env python3
"""Compare normalized inventory snapshots and report attack-surface drift."""
import argparse,json
from datetime import datetime,timezone
from pathlib import Path
def asset_key(asset):return (str(asset.get("type","")).lower(),str(asset.get("value","")).strip().lower())
def compare(previous,current):
 old={asset_key(x):x for x in previous.get("assets",[])};new={asset_key(x):x for x in current.get("assets",[])}
 added=[new[k] for k in sorted(new.keys()-old.keys())];removed=[old[k] for k in sorted(old.keys()-new.keys())];changed=[]
 for k in sorted(old.keys()&new.keys()):
  a,b=old[k],new[k]
  if int(a.get("risk_score",0))!=int(b.get("risk_score",0)) or a.get("assessment")!=b.get("assessment"):
   changed.append({"type":k[0],"value":k[1],"previous_score":a.get("risk_score",0),"current_score":b.get("risk_score",0),"previous_assessment":a.get("assessment"),"current_assessment":b.get("assessment")})
 return {"target":current.get("target"),"generated_at":datetime.now(timezone.utc).isoformat(),"previous_scan_id":previous.get("scan_id"),"current_scan_id":current.get("scan_id"),"added_count":len(added),"removed_count":len(removed),"changed_count":len(changed),"added":added,"removed":removed,"changed":changed}
def main():
 p=argparse.ArgumentParser(description="Compare two normalized inventory JSON snapshots");p.add_argument("previous");p.add_argument("current");p.add_argument("--out",default="reports/delta.json");a=p.parse_args()
 old=json.loads(Path(a.previous).read_text(encoding="utf-8"));new=json.loads(Path(a.current).read_text(encoding="utf-8"))
 if old.get("target")!=new.get("target"):p.error("snapshots must belong to the same target")
 delta=compare(old,new);out=Path(a.out);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(delta,indent=2),encoding="utf-8")
 print(f"Added: {delta['added_count']}; removed: {delta['removed_count']}; changed: {delta['changed_count']}. Report: {out}")
if __name__=="__main__":main()
