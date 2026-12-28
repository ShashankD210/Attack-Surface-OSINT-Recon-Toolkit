"""Persistent remediation work items, user accounts and audit trail."""
import hashlib,json,sqlite3
from datetime import date,datetime,timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
STATUSES={"new","triaged","in_progress","accepted_risk","resolved","dismissed"}
ROLES={"admin","analyst","viewer"}
def now():return datetime.now(timezone.utc).isoformat()
def connect(path=None):
 p=Path(path or "reports/platform.sqlite3")
 if not p.is_absolute():p=ROOT/p
 p.parent.mkdir(parents=True,exist_ok=True);db=sqlite3.connect(p,timeout=15);db.row_factory=sqlite3.Row;db.execute("PRAGMA foreign_keys=ON");return db
def init_db(path=None):
 with connect(path) as db:
  db.executescript("""
  CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('admin','analyst','viewer')),active INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL,last_login TEXT);
  CREATE TABLE IF NOT EXISTS work_items(id INTEGER PRIMARY KEY,asset_key TEXT UNIQUE NOT NULL,target TEXT NOT NULL DEFAULT 'unknown',asset_type TEXT NOT NULL,asset_value TEXT NOT NULL,risk_score INTEGER NOT NULL,confidence REAL NOT NULL,assessment TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'new',assigned_to TEXT,due_date TEXT,notes TEXT NOT NULL DEFAULT '',first_seen TEXT NOT NULL,last_seen TEXT NOT NULL,updated_at TEXT NOT NULL);
  CREATE INDEX IF NOT EXISTS work_items_status_risk ON work_items(status,risk_score);
  CREATE TABLE IF NOT EXISTS audit_events(id INTEGER PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,object_type TEXT NOT NULL,object_id TEXT,details TEXT NOT NULL DEFAULT '{}',created_at TEXT NOT NULL);
  """)
  user_columns={row[1] for row in db.execute("PRAGMA table_info(users)")}
  if "email" not in user_columns: db.execute("ALTER TABLE users ADD COLUMN email TEXT")
  if "session_epoch" not in user_columns: db.execute("ALTER TABLE users ADD COLUMN session_epoch INTEGER NOT NULL DEFAULT 0")
  columns={row[1] for row in db.execute("PRAGMA table_info(work_items)")}
  if "target" not in columns: db.execute("ALTER TABLE work_items ADD COLUMN target TEXT NOT NULL DEFAULT 'unknown'")
def asset_key(asset,target="unknown"):return hashlib.sha256((str(target)+"|"+str(asset.get("type",""))+"|"+str(asset.get("value","")).strip().lower()).encode()).hexdigest()
def audit(actor,action,object_type,object_id=None,details=None,path=None):
 init_db(path)
 with connect(path) as db:db.execute("INSERT INTO audit_events(actor,action,object_type,object_id,details,created_at) VALUES(?,?,?,?,?,?)",(actor,action,object_type,str(object_id) if object_id is not None else None,json.dumps(details or {},ensure_ascii=False),now()))
def sync_work_items(inventory,path=None):
 init_db(path);created=refreshed=0;target=str(inventory.get("target","unknown"))
 with connect(path) as db:
  for asset in inventory.get("assets",[]):
   score=int(asset.get("risk_score",0))
   if score<40:continue
   stamp=now();key=asset_key(asset,target)
   cur=db.execute("""INSERT OR IGNORE INTO work_items(asset_key,target,asset_type,asset_value,risk_score,confidence,assessment,status,first_seen,last_seen,updated_at) VALUES(?,?,?,?,?,?,?,'new',?,?,?)""",(key,target,str(asset.get("type","unknown")),str(asset.get("value","")),score,float(asset.get("confidence",0)),str(asset.get("assessment","needs_review")),stamp,stamp,stamp))
   if cur.rowcount:created+=1
   else:
    db.execute("UPDATE work_items SET risk_score=?,confidence=?,assessment=?,last_seen=?,updated_at=? WHERE asset_key=?",(score,float(asset.get("confidence",0)),str(asset.get("assessment","needs_review")),stamp,stamp,key));refreshed+=1
 return {"created":created,"refreshed":refreshed}
def list_work_items(path=None,limit=200,status=None):
 init_db(path);sql="SELECT * FROM work_items";params=[]
 if status:
  if status not in STATUSES:raise ValueError("invalid status")
  sql+=" WHERE status=?";params.append(status)
 sql+=" ORDER BY risk_score DESC,updated_at DESC LIMIT ?";params.append(max(1,min(int(limit),1000)))
 with connect(path) as db:return [dict(x) for x in db.execute(sql,params).fetchall()]
def update_work_item(item_id,*,status=None,assigned_to=None,due_date=None,note=None,actor="cli",path=None):
 init_db(path)
 if status is not None and status not in STATUSES:raise ValueError("invalid status")
 if due_date:
  try:
   if date.fromisoformat(due_date).isoformat()!=due_date:raise ValueError()
  except ValueError:raise ValueError("due date must use YYYY-MM-DD")
 with connect(path) as db:
  row=db.execute("SELECT * FROM work_items WHERE id=?",(int(item_id),)).fetchone()
  if row is None:raise LookupError("work item not found")
  notes=row["notes"]
  if note:notes=(notes+"\n" if notes else "")+f"[{now()}] {note[:2000]}"
  db.execute("UPDATE work_items SET status=?,assigned_to=?,due_date=?,notes=?,updated_at=? WHERE id=?",(status if status is not None else row["status"],assigned_to if assigned_to is not None else row["assigned_to"],due_date if due_date is not None else row["due_date"],notes,now(),int(item_id)))
 audit(actor,"update","work_item",item_id,{"status":status,"assigned_to":assigned_to,"due_date":due_date,"note_added":bool(note)},path)
def create_user(username,password,hash_password,role="viewer",path=None,*,email=None):
 username=username.strip()
 if role not in ROLES:raise ValueError("role must be admin, analyst or viewer")
 if not username or len(username)>80 or any(c.isspace() for c in username):raise ValueError("username must be 1-80 characters with no spaces")
 if len(password)<14:raise ValueError("password must be at least 14 characters")
 if email is not None:
  from email.utils import parseaddr
  email=str(email).strip()
  if len(email)>254 or parseaddr(email)[1]!=email or "@" not in email:raise ValueError("invalid email address")
 init_db(path)
 with connect(path) as db:db.execute("INSERT INTO users(username,password_hash,role,created_at,email) VALUES(?,?,?,?,?)",(username,hash_password(password),role,now(),email))
 audit(username,"create","user",username,{"role":role},path)
