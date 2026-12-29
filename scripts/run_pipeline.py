#!/usr/bin/env python3
"""Passive-first authorized OSINT pipeline with history, JSON logs and enriched inventory."""
import argparse, csv, json, os, re, subprocess, sys, uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(Path(__file__).resolve().parent))
from platform_core import ScanHistory, configure_logging, enrich_inventory, load_config, logger
from platform_services import sync_work_items
from compare_scans import compare as compare_inventories
from postgres_runtime_guard import require_legacy_pipeline_backend
PASSIVE_TOOLS=[
("crtsh_subdomains.py",["{domain}","--json","{out}/data/subdomains.json","--txt","{out}/data/subdomains.txt"]),
("whois_dns_recon.py",["{domain}","--json","{out}/data/whois_dns.json"]),
("wayback_urls.py",["{domain}","--json","{out}/data/wayback.json"]),
("ipinfo_asn_lookup.py",["{domain}","--json","{out}/data/asn.json"])]
ACTIVE_TOOLS=[
("dns_zone_transfer_check.py",["{domain}"]),
("tech_fingerprint.py",["https://{domain}","--json","{out}/data/tech.json"]),
("cloud_bucket_enum.py",["{domain}","--json","{out}/data/buckets.json"]),
("ssl_cert_inspector.py",["{domain}","--json","{out}/data/certs.json"]),
("security_headers_check.py",["https://{domain}","--json","{out}/data/headers.json"]),
("robots_sitemap_recon.py",["https://{domain}","--json","{out}/data/robots_sitemap.json"]),
("subdomain_takeover_check.py",["{out}/data/subdomains.txt","--json","{out}/data/takeover.json"])]
def positive_timeout(value):
    try:
        seconds = int(value)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError("stage timeout must be an integer number of seconds") from exc
    if seconds < 1 or seconds > 3600:
        raise argparse.ArgumentTypeError("stage timeout must be between 1 and 3600 seconds")
    return seconds

def validate_domain(value):
    value=value.strip().rstrip(".").lower()
    if not value or len(value)>253 or value.startswith("-"): raise argparse.ArgumentTypeError("provide a valid DNS hostname, e.g. example.com")
    try: value=value.encode("idna").decode("ascii")
    except UnicodeError: raise argparse.ArgumentTypeError("target is not a valid IDNA hostname")
    labels=value.split(".")
    if len(labels)<2 or any(not x or len(x)>63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",x) for x in labels):
        raise argparse.ArgumentTypeError("provide a valid DNS hostname, e.g. example.com")
    return value
def resolve_output_directory(base,scan_id,isolate=False):
    out=Path(base).expanduser()
    if not out.is_absolute():
        out=ROOT/out
    out=out.resolve()
    return (out/scan_id).resolve() if isolate else out

def run(cmd,stage,scan_id,target,timeout=900):
    logger.info("stage_started",extra={"scan_id":scan_id,"target":target,"stage":stage,"status":"started"})
    try:
        subprocess.run(cmd,cwd=str(ROOT),check=True,timeout=timeout)
    except subprocess.TimeoutExpired:
        logger.error("stage_timed_out",extra={"scan_id":scan_id,"target":target,"stage":stage,"status":"timed_out","error":f"stage exceeded {timeout} seconds"})
        raise
    logger.info("stage_completed",extra={"scan_id":scan_id,"target":target,"stage":stage,"status":"completed"})
def write_inventory_csv(inventory,path):
    fields=["type","value","source","sources","risk_score","confidence","assessment","confirmed_vulnerability","risk_reasons"]
    with open(path,"w",newline="",encoding="utf-8") as stream:
        writer=csv.DictWriter(stream,fieldnames=fields); writer.writeheader()
        for asset in inventory.get("assets",[]):
            writer.writerow({k:json.dumps(asset.get(k),ensure_ascii=False) if isinstance(asset.get(k),(list,dict)) else asset.get(k,"") for k in fields})
def main():
    p=argparse.ArgumentParser(description="Run passive OSINT; active checks require explicit opt-in.")
    p.add_argument("domain",type=validate_domain); p.add_argument("--out"); p.add_argument("--skip",nargs="*",default=[])
    p.add_argument("--venv",default="scripts/venv"); p.add_argument("--no-pdf",action="store_true")
    p.add_argument("--include-active",action="store_true"); p.add_argument("--config")
    p.add_argument("--stage-timeout-seconds",type=positive_timeout,default=900,
                   help="maximum duration for each scanner/report subprocess (1-3600 seconds)")
    p.add_argument("--isolate-output",action="store_true",
                   help="write this run's artifacts beneath a unique scan-ID subdirectory")
    p.add_argument("--tenant-worker",action="store_true",
                   help="worker mode: skip all local scan-history and remediation persistence")
    args=p.parse_args()
    if args.tenant_worker and os.environ.get("AST_SCAN_QUEUE_WORKER") != "1":
        p.error("--tenant-worker is reserved for the authenticated PostgreSQL queue worker")
    config=load_config(args.config)
    try:
        # Queue workers supply a private per-job SQLite path for the legacy guard.
        # They skip all local persistence below and write results through tenant APIs.
        platform_database = os.environ.get("AST_PLATFORM_DB") if args.tenant_worker else config.get("platform", {}).get("database")
        require_legacy_pipeline_backend(platform_database=platform_database)
    except RuntimeError as exc:
        p.error(str(exc))
    scan_id=uuid.uuid4().hex
    out=resolve_output_directory(
        args.out or config.get("output",{}).get("directory","reports"),
        scan_id,args.isolate_output
    )
    if args.isolate_output:
        config.setdefault("output",{})["log_file"]=str(out/"toolkit.jsonl")
    configure_logging(config,out)
    mode="active_opt_in" if args.include_active else "passive"
    history=None if args.tenant_worker else ScanHistory(config.get("output",{}).get("history_database","reports/scan-history.sqlite3"))
    if history:
        history.start(scan_id,args.domain,mode,out)
    logger.info("scan_started",extra={"scan_id":scan_id,"target":args.domain,"status":mode})
    venv=Path(args.venv); venv=venv if venv.is_absolute() else ROOT/venv
    py=venv/"bin"/"python"
    if not py.is_file():
        if history: history.finish(scan_id,"failed",error=f"virtual environment not found: {py}")
        p.error(f"virtual environment not found at {py}; run 'make setup' first")
    data_dir,reports_dir=out/"data",out/"reports"; data_dir.mkdir(parents=True,exist_ok=True); reports_dir.mkdir(parents=True,exist_ok=True)
    failures=[]
    for filename,template in PASSIVE_TOOLS+(ACTIVE_TOOLS if args.include_active else []):
        if filename in set(args.skip):
            logger.info("stage_skipped",extra={"scan_id":scan_id,"target":args.domain,"stage":filename}); continue
        cmd=[str(py),str(ROOT/"scripts"/filename)]+[v.format(domain=args.domain,out=str(out)) for v in template]
        try: run(cmd,filename,scan_id,args.domain,args.stage_timeout_seconds)
        except (subprocess.CalledProcessError,subprocess.TimeoutExpired) as exc:
            failures.append(filename); logger.error("stage_failed",extra={"scan_id":scan_id,"target":args.domain,"stage":filename,"status":"failed","error":str(exc)})
    prefix=reports_dir/"inventory"; inventory_path=Path(str(prefix)+".json")
    try:
        run([str(py),str(ROOT/"scripts/merge_inventory.py"),str(out)+os.sep,"--out",str(prefix)],"merge_inventory",scan_id,args.domain,args.stage_timeout_seconds)
        inventory=json.loads(inventory_path.read_text(encoding="utf-8")); inventory["target"]=args.domain
        inventory=enrich_inventory(inventory,config)
        inventory["scan_id"]=scan_id
        inventory["generated_at"]=__import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()
        inventory_path.write_text(json.dumps(inventory,indent=2,ensure_ascii=False),encoding="utf-8")
        snapshot_dir=out/"snapshots"; snapshot_dir.mkdir(parents=True,exist_ok=True)
        previous=None
        for candidate in sorted(snapshot_dir.glob("*.json"),key=lambda x:x.stat().st_mtime,reverse=True):
            try:
                prior=json.loads(candidate.read_text(encoding="utf-8"))
                if prior.get("target")==args.domain: previous=prior; break
            except (OSError,ValueError): continue
        snapshot_path=snapshot_dir/(scan_id+".json")
        snapshot_path.write_text(json.dumps(inventory,indent=2,ensure_ascii=False),encoding="utf-8")
        if previous:
            delta=compare_inventories(previous,inventory)
            (reports_dir/"delta.json").write_text(json.dumps(delta,indent=2,ensure_ascii=False),encoding="utf-8")
        if not args.tenant_worker:
            db_path=os.environ.get("AST_PLATFORM_DB",config.get("platform",{}).get("database","reports/platform.sqlite3"))
            sync_result=sync_work_items(inventory,db_path)
            logger.info("remediation_sync",extra={"scan_id":scan_id,"target":args.domain,"stage":"work_items","status":"completed","error":json.dumps(sync_result)})
        write_inventory_csv(inventory,Path(str(prefix)+".csv"))
        run([str(py),str(ROOT/"scripts/generate_dashboard.py"),str(inventory_path),"--out",str(reports_dir/"report.html")],"dashboard",scan_id,args.domain,args.stage_timeout_seconds)
        run([str(py),str(ROOT/"scripts/export_reports.py"),str(inventory_path),"--out-dir",str(reports_dir)],"report_exports",scan_id,args.domain,args.stage_timeout_seconds)
    except (subprocess.CalledProcessError,subprocess.TimeoutExpired,OSError,ValueError) as exc:
        if history: history.finish(scan_id,"failed",error=str(exc))
        logger.exception("report_generation_failed",extra={"scan_id":scan_id,"target":args.domain}); return 1
    if not args.no_pdf:
        try: run([str(py),str(ROOT/"scripts/generate_single_pdf.py"),str(out),"--out",str(reports_dir/"report.pdf")],"pdf_report",scan_id,args.domain,args.stage_timeout_seconds)
        except (subprocess.CalledProcessError,subprocess.TimeoutExpired) as exc:
            failures.append("generate_single_pdf.py"); logger.error("pdf_generation_failed",extra={"scan_id":scan_id,"target":args.domain,"error":str(exc)})
    status="partial" if failures else "completed"
    if history: history.finish(scan_id,status,inventory.get("asset_count",0),inventory.get("risk_summary",{}))
    logger.info("scan_finished",extra={"scan_id":scan_id,"target":args.domain,"status":status,"stage":"pipeline"})
    print(f"Pipeline {status}. Scan ID: {scan_id}. Data: {data_dir}. Reports: {reports_dir}")
    if failures: print("Failed stages: "+", ".join(failures),file=sys.stderr); return 1
    return 0
if __name__=="__main__": raise SystemExit(main())
