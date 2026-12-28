#!/usr/bin/env python3
"""Optional passive-only scheduled scan runner; disabled unless explicitly enabled."""
import argparse,logging,subprocess,sys,os,json,urllib.request
from pathlib import Path
from apscheduler.schedulers.blocking import BlockingScheduler
from apscheduler.triggers.cron import CronTrigger
try:
 from .platform_core import load_config
 from .postgres_runtime_guard import require_legacy_pipeline_backend
except ImportError:
 from platform_core import load_config
 from postgres_runtime_guard import require_legacy_pipeline_backend
ROOT=Path(__file__).resolve().parents[1]
def alert(event,details):
 url=os.environ.get("AST_ALERT_WEBHOOK_URL","")
 if not url:return
 try:
  payload=json.dumps({"source":"attack-surface-toolkit","event":event,"details":details}).encode("utf-8")
  req=urllib.request.Request(url,data=payload,headers={"Content-Type":"application/json"},method="POST")
  with urllib.request.urlopen(req,timeout=8) as response: logging.info("alert webhook returned HTTP %s",response.status)
 except Exception as exc: logging.error("alert webhook failed: %s",exc)
logging.basicConfig(level=logging.INFO,format="%(asctime)s %(levelname)s %(message)s")
def main():
 p=argparse.ArgumentParser(description="Run configured passive scans on a cron schedule")
 p.add_argument("--enable",action="store_true",help="Explicitly enable the scheduler process");p.add_argument("--config");a=p.parse_args()
 if not a.enable:p.error("scheduler is disabled by default; pass --enable after reviewing target scope")
 cfg=load_config(a.config)
 try:
  require_legacy_pipeline_backend(platform_database=cfg.get("platform", {}).get("database"))
 except RuntimeError as exc:
  p.error(str(exc))
 settings=cfg.get("scheduler",{})
 if not settings.get("enabled",False):p.error("set [scheduler].enabled = true in the selected TOML config")
 targets=settings.get("targets",[])
 if not targets:p.error("add authorized DNS hostnames to scheduler.targets")
 cron=settings.get("cron","0 2 * * *");zone=settings.get("timezone","UTC")
 def scan_all():
  for target in targets:
   logging.info("starting passive scheduled scan for %s",target)
   result=subprocess.run([sys.executable,str(ROOT/"scripts/run_pipeline.py"),str(target),"--config",str(cfg["_config_path"])],cwd=ROOT,check=False)
   logging.info("scheduled scan for %s exited %s",target,result.returncode)
   if result.returncode:alert("scheduled_scan_failed",{"target":target,"exit_code":result.returncode})
 scheduler=BlockingScheduler(timezone=zone)
 scheduler.add_job(scan_all,CronTrigger.from_crontab(cron,timezone=zone),id="passive-attack-surface-scans",max_instances=1,coalesce=True,misfire_grace_time=3600)
 logging.info("scheduler enabled; cron=%s timezone=%s targets=%s (passive-only)",cron,zone,len(targets))
 try:scheduler.start()
 except (KeyboardInterrupt,SystemExit):logging.info("scheduler stopped")
if __name__=="__main__":main()
