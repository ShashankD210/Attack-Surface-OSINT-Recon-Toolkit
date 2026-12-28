import os,tempfile,unittest
from pathlib import Path
from werkzeug.security import generate_password_hash
from scripts.platform_services import init_db,sync_work_items,list_work_items,update_work_item,create_user
from scripts.compare_scans import compare
class WorkItemTests(unittest.TestCase):
 def test_sync_preserves_workflow_state(self):
  with tempfile.TemporaryDirectory() as d:
   db=Path(d)/"platform.sqlite3";inv={"target":"example.com","assets":[{"type":"hostname","value":"api.example.com","risk_score":75,"confidence":.9,"assessment":"high_review"}]}
   self.assertEqual(sync_work_items(inv,db)["created"],1)
   item=list_work_items(db)[0];update_work_item(item["id"],status="in_progress",assigned_to="secops",path=db)
   sync_work_items(inv,db);again=list_work_items(db)[0]
   self.assertEqual(again["status"],"in_progress");self.assertEqual(again["assigned_to"],"secops");self.assertEqual(again["target"],"example.com")
 def test_due_date_and_status_validation(self):
  with tempfile.TemporaryDirectory() as d:
   db=Path(d)/"platform.sqlite3";sync_work_items({"assets":[{"type":"host","value":"a.example","risk_score":50}]},db);item=list_work_items(db)[0]
   with self.assertRaises(ValueError):update_work_item(item["id"],due_date="tomorrow",path=db)
   with self.assertRaises(ValueError):update_work_item(item["id"],status="unknown",path=db)
 def test_user_password_minimum(self):
  with tempfile.TemporaryDirectory() as d:
   with self.assertRaises(ValueError):create_user("admin","short",generate_password_hash,"admin",Path(d)/"users.db")
class InventoryThresholdTests(unittest.TestCase):
 def test_source_alias_and_custom_thresholds(self):
  from scripts.platform_core import enrich_inventory
  inv=enrich_inventory({"assets":[{"type":"hostname","value":"edge.example.com","source":"crtsh_subdomains"}]},{"scoring":{"high_threshold":20,"medium_threshold":10}})
  self.assertEqual(inv["assets"][0]["confidence"],.9)
  self.assertEqual(inv["assets"][0]["assessment"],"high_review")
class SnapshotTests(unittest.TestCase):
 def test_delta_added_removed_changed(self):
  old={"target":"example.com","scan_id":"old","assets":[{"type":"host","value":"old.example","risk_score":10},{"type":"host","value":"same.example","risk_score":10}]}
  new={"target":"example.com","scan_id":"new","assets":[{"type":"host","value":"new.example","risk_score":20},{"type":"host","value":"same.example","risk_score":80}]}
  delta=compare(old,new);self.assertEqual(delta["added_count"],1);self.assertEqual(delta["removed_count"],1);self.assertEqual(delta["changed_count"],1)
class WebConsoleTests(unittest.TestCase):
 def test_login_and_role_permissions(self):
  from scripts.web_platform import create_app
  with tempfile.TemporaryDirectory() as d:
   db=Path(d)/"platform.sqlite3";os.environ["AST_PLATFORM_DB"]=str(db);os.environ["AST_WEB_SECRET_KEY"]="test-secret-key-long-enough-for-ci-and-development-only"
   create_user("read_only_user","very-long-test-password-123",generate_password_hash,"viewer",db)
   app=create_app();app.config["WTF_CSRF_ENABLED"]=False;client=app.test_client()
   self.assertEqual(client.get("/").status_code,302)
   self.assertEqual(client.post("/login",data={"username":"read_only_user","password":"very-long-test-password-123"}).status_code,302)
   self.assertEqual(client.get("/").status_code,200)
   self.assertEqual(client.post("/work-items/1",data={"status":"resolved"}).status_code,403)
   os.environ.pop("AST_PLATFORM_DB",None);os.environ.pop("AST_WEB_SECRET_KEY",None)
if __name__=="__main__":unittest.main()

class RetentionTests(unittest.TestCase):
 def test_jsonl_retention_dry_run_then_apply(self):
  import json
  from datetime import datetime,timedelta,timezone
  from scripts.retention import prune_jsonl
  with tempfile.TemporaryDirectory() as d:
   path=Path(d)/"events.jsonl"
   old=(datetime.now(timezone.utc)-timedelta(days=60)).isoformat()
   fresh=datetime.now(timezone.utc).isoformat()
   path.write_text(json.dumps({"timestamp":old})+"\n"+json.dumps({"timestamp":fresh})+"\n",encoding="utf-8")
   self.assertEqual(prune_jsonl(path,30,False)["removed"],1)
   self.assertEqual(len(path.read_text(encoding="utf-8").splitlines()),2)
   self.assertEqual(prune_jsonl(path,30,True)["removed"],1)
   self.assertEqual(len(path.read_text(encoding="utf-8").splitlines()),1)
