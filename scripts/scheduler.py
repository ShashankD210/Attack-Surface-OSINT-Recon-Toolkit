#!/usr/bin/env python3
"""Optional passive-only scheduled scan runner; disabled unless explicitly enabled."""
import argparse,logging,subprocess,sys
from pathlib import Path
from apscheduler.schedulers.blocking import BlockingScheduler
from apscheduler.triggers.cron import CronTrigger
try:from .platform_core import load_config
except ImportError:from platform_core import load_config
ROOT=Path(__file__).resolve().parents[1]
logging.basicConfig(level=logging.INFO,format="%(asctime)s %(levelname)s %(message)s")
def main():
 p=argparse.ArgumentParser(description="Run configured passive scans on a cron schedule")
 p.add_argument("--enable",action="store_true",help="Explicitly enable the scheduler process");p.add_argument("--config");a=p.parse_args()
 if not a.enable:p.error("scheduler is disabled by default; pass --enable after reviewing target scope")
 cfg=load_config(a.config);settings=cfg.get("scheduler",{})
 if not settings.get("enabled",False):p.error("set [scheduler].enabled = true in the selected TOML config")
 targets=settings.get("targets",[])
 if not targets:p.error("add authorized DNS hostnames to scheduler.targets")
 cron=settings.get("cron","0 2 * * *");zone=settings.get("timezone","UTC")
 def scan_all():
  for target in targets:
   logging.info("starting passive scheduled scan for %s",target)
   result=subprocess.run([sys.executable,str(ROOT/"scripts/run_pipeline.py"),str(target),"--config",str(cfg["_config_path"])],cwd=ROOT,check=False)
   logging.info("scheduled scan for %s exited %s",target,result.returncode)
 scheduler=BlockingScheduler(timezone=zone)
 scheduler.add_job(scan_all,CronTrigger.from_crontab(cron,timezone=zone),id="passive-attack-surface-scans",max_instances=1,coalesce=True,misfire_grace_time=3600)
 logging.info("scheduler enabled; cron=%s timezone=%s targets=%s (passive-only)",cron,zone,len(targets))
 try:scheduler.start()
 except (KeyboardInterrupt,SystemExit):logging.info("scheduler stopped")
if __name__=="__main__":main()
