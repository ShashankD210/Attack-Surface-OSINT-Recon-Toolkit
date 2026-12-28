#!/usr/bin/env python3
"""Authenticated local web console for scan history and remediation tracking."""
import argparse,os,hmac,hashlib
from functools import wraps
from datetime import datetime,timezone
from pathlib import Path
from flask import Flask,abort,flash,g,redirect,render_template_string,request,session,url_for
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash,generate_password_hash
try:
 from .platform_services import audit,connect,create_user,init_db,list_work_items,update_work_item,STATUSES
 from .auth_security import init_auth_schema,login_is_locked,record_login_failure,clear_login_failures,password_reset_is_locked,record_password_reset_attempt,issue_password_reset,consume_password_reset,enroll_totp,verify_totp,verify_recovery_code
 from .platform_core import ScanHistory,load_config,load_dotenv
except ImportError:
 from platform_services import audit,connect,create_user,init_db,list_work_items,update_work_item,STATUSES
 from auth_security import init_auth_schema,login_is_locked,record_login_failure,clear_login_failures,password_reset_is_locked,record_password_reset_attempt,issue_password_reset,consume_password_reset,enroll_totp,verify_totp,verify_recovery_code
 from platform_core import ScanHistory,load_config,load_dotenv
ROOT=Path(__file__).resolve().parents[1]
try:
 from .email_delivery import send_password_reset_email
except ImportError:
 from email_delivery import send_password_reset_email
PAGE="""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ASM Operations</title><style>body{font:15px system-ui;background:#10141d;color:#e8edf5;margin:0}header,main{max-width:1200px;margin:auto;padding:22px}header{border-bottom:1px solid #30394b}a{color:#9cc3ff}.muted{color:#a5afc2}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}.card,section{background:#1a2230;border:1px solid #30394b;border-radius:9px;padding:15px;margin:12px 0}.num{font-size:26px;font-weight:700}table{border-collapse:collapse;width:100%;min-width:780px}th,td{text-align:left;padding:9px;border-bottom:1px solid #30394b}input,select,button{font:inherit;padding:8px;border-radius:5px;border:1px solid #526079;background:#101722;color:#edf2fa}button{cursor:pointer;background:#2d4770}.wrap{overflow:auto}.flash{background:#493b22;padding:9px;margin:8px 0;border-radius:6px}.right{float:right}</style></head><body>
<header><strong>Attack Surface Operations</strong><span class="right">Signed in as {{ user.username }} · {{ user.role }} · <form style="display:inline" method="post" action="{{ url_for('logout') }}"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button>Sign out</button></form></span><p class="muted">Authorized asset inventory · scan history · remediation workflow</p></header><main>
{% with messages=get_flashed_messages() %}{% for message in messages %}<div class="flash">{{ message }}</div>{% endfor %}{% endwith %}
<div class="grid"><div class="card"><div class="num">{{ assets|length }}</div><div class="muted">Assets in latest inventory</div></div><div class="card"><div class="num">{{ scans|length }}</div><div class="muted">Recent scans</div></div><div class="card"><div class="num">{{ open_items }}</div><div class="muted">Open remediation items</div></div><div class="card"><div class="num">{{ high_items }}</div><div class="muted">High priority items</div></div></div>
<section><h2>Recent scans</h2><div class="wrap"><table><tr><th>Target</th><th>Started</th><th>Status</th><th>Mode</th><th>Assets</th></tr>{% for s in scans %}<tr><td>{{ s.target }}</td><td>{{ s.started_at }}</td><td>{{ s.status }}</td><td>{{ s.mode }}</td><td>{{ s.asset_count }}</td></tr>{% else %}<tr><td colspan="5">No scan history yet.</td></tr>{% endfor %}</table></div></section>
<section><h2>Remediation work queue</h2><p class="muted">Heuristic candidate findings require human validation. Changes are audited.</p><div class="wrap"><table><tr><th>Target</th><th>Asset</th><th>Risk</th><th>Confidence</th><th>Status</th><th>Owner</th><th>Due</th><th>Update</th></tr>
{% for item in items %}<tr><td>{{ item.target }}</td><td>{{ item.asset_type }} · {{ item.asset_value }}</td><td>{{ item.risk_score }}</td><td>{{ item.confidence }}</td><td>{{ item.status }}</td><td>{{ item.assigned_to or '—' }}</td><td>{{ item.due_date or '—' }}</td><td>{% if user.role != 'viewer' %}<form method="post" action="{{ url_for('update_item',item_id=item.id) }}"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><select name="status">{% for st in statuses %}<option value="{{ st }}" {% if st==item.status %}selected{% endif %}>{{ st }}</option>{% endfor %}</select><input name="assigned_to" placeholder="Owner" value="{{ item.assigned_to or '' }}"><input name="due_date" type="date" value="{{ item.due_date or '' }}"><button>Save</button></form>{% else %}Read only{% endif %}</td></tr>{% else %}<tr><td colspan="8">No tracked work items yet.</td></tr>{% endfor %}</table></div></section>
<section><h2>Latest inventory</h2><div class="wrap"><table><tr><th>Type</th><th>Asset</th><th>Risk</th><th>Confidence</th><th>Assessment</th></tr>{% for asset in assets[:100] %}<tr><td>{{ asset.type }}</td><td>{{ asset.value }}</td><td>{{ asset.risk_score }}</td><td>{{ asset.confidence }}</td><td>{{ asset.assessment }}</td></tr>{% else %}<tr><td colspan="5">No inventory found.</td></tr>{% endfor %}</table></div></section>
</main></body></html>"""
LOGIN="""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ASM Sign in</title><style>body{font:16px system-ui;background:#10141d;color:#edf2fa;display:grid;place-items:center;min-height:100vh}.box{background:#1a2230;padding:28px;border-radius:10px;width:min(360px,90vw)}input,button{box-sizing:border-box;width:100%;padding:11px;margin:8px 0;border-radius:6px;border:1px solid #526079;background:#101722;color:white}button{background:#31538a;cursor:pointer}</style><div class="box"><h1>ASM Operations</h1><p>Sign in to your workspace.</p>{% with messages=get_flashed_messages() %}{% for m in messages %}<p>{{ m }}</p>{% endfor %}{% endwith %}<form method="post"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input name="username" autocomplete="username" required placeholder="Username"><input name="password" type="password" autocomplete="current-password" required placeholder="Password"><input name="otp" inputmode="numeric" autocomplete="one-time-code" placeholder="Authenticator code (if enabled)"><button>Sign in</button></form><p><a href="{{ url_for('password_reset_request') }}">Forgot password?</a></p></div></html>"""
RESET_REQUEST="""<!doctype html><html lang="en"><meta charset="utf-8"><title>Request password reset</title><form method="post"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><label>Username <input name="username" required></label><button>Send reset link</button></form><p><a href="{{ url_for('login') }}">Back to sign in</a></p></html>"""
RESET_FORM="""<!doctype html><html lang="en"><meta charset="utf-8"><title>Reset password</title><form method="post"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><label>New password <input type="password" name="password" minlength="14" required></label><label>Confirm password <input type="password" name="confirm_password" minlength="14" required></label><button>Reset password</button></form></html>"""
def _validate_web_backend():
 backend=os.environ.get("AST_WEB_BACKEND","sqlite").strip().lower()
 if backend != "sqlite":
  raise RuntimeError("The Flask request/session lifecycle is still SQLite-backed. PostgreSQL web cutover is not available; keep AST_WEB_BACKEND=sqlite until the complete adapter is deployed.")
 db_path=os.environ.get("AST_PLATFORM_DB","reports/platform.sqlite3").strip().lower()
 if db_path.startswith(("postgres://","postgresql://")):
  raise RuntimeError("AST_PLATFORM_DB must be a SQLite file path for the current Flask runtime; PostgreSQL DSNs are not supported here.")


def _prometheus_label_value(value):
 """Escape untrusted label text according to Prometheus exposition rules."""
 return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _validate_cookie_security():
 secure=os.environ.get("AST_COOKIE_SECURE","0").strip()
 if secure not in {"0","1"}:
  raise RuntimeError("AST_COOKIE_SECURE must be exactly 0 or 1.")
 host=os.environ.get("AST_WEB_HOST","127.0.0.1").strip().lower()
 if host not in {"127.0.0.1","localhost","::1"} and secure != "1":
  raise RuntimeError("AST_COOKIE_SECURE=1 is required when AST_WEB_HOST is not loopback; terminate TLS at the trusted reverse proxy.")
 return secure == "1"


def create_app(config_path=None):
 load_dotenv()
 backend=os.environ.get("AST_WEB_BACKEND","sqlite").strip().lower()
 if backend=="postgres":
  try:
   from .postgres_web_platform import create_app as create_postgres_app
  except ImportError:
   from postgres_web_platform import create_app as create_postgres_app
  return create_postgres_app(config_path)
 _validate_web_backend()
 cookie_secure=_validate_cookie_security()
 secret=os.environ.get("AST_WEB_SECRET_KEY")
 if not secret or len(secret)<32:raise RuntimeError("Set AST_WEB_SECRET_KEY to a random value of at least 32 characters.")
 cfg=load_config(config_path);app=Flask(__name__);app.secret_key=secret
 app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE="Lax",SESSION_COOKIE_SECURE=cookie_secure,PERMANENT_SESSION_LIFETIME=28800,MAX_CONTENT_LENGTH=1024*1024)
 CSRFProtect(app);db_path=os.environ.get("AST_PLATFORM_DB","reports/platform.sqlite3");init_db(db_path);init_auth_schema(db_path)
 inventory_path=Path(os.environ.get("AST_INVENTORY_PATH","reports/reports/inventory.json"))
 if not inventory_path.is_absolute():inventory_path=ROOT/inventory_path
 history_path=cfg.get("output",{}).get("history_database","reports/scan-history.sqlite3")
 def current_user():
  uid=session.get("user_id")
  if not uid:return None
  with connect(db_path) as db:row=db.execute("SELECT id,username,role,active,session_epoch FROM users WHERE id=?",(uid,)).fetchone()
  if not row or not row["active"]:
   session.clear()
   return None
  if session.get("session_epoch") != row["session_epoch"]:
   session.clear()
   return None
  return dict(row)
 def login_required(fn):
  @wraps(fn)
  def wrapped(*args,**kwargs):
   user=current_user()
   if not user:return redirect(url_for("login",next=request.path))
   g.asm_user=user;return fn(*args,**kwargs)
  return wrapped
 def role_required(*roles):
  def deco(fn):
   @wraps(fn)
   @login_required
   def wrapped(*args,**kwargs):
    if g.asm_user["role"] not in roles:abort(403)
    return fn(*args,**kwargs)
   return wrapped
  return deco
 @app.after_request
 def secure_headers(response):
  response.headers["X-Content-Type-Options"]="nosniff";response.headers["X-Frame-Options"]="DENY";response.headers["Referrer-Policy"]="same-origin"
  response.headers["Content-Security-Policy"]="default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
  if request.path.startswith("/password-reset"):
   response.headers["Cache-Control"]="no-store"
   response.headers["Pragma"]="no-cache"
   response.headers["Referrer-Policy"]="no-referrer"
  return response
 @app.get("/healthz")
 def health():
  try:
   with connect(db_path) as db: db.execute("SELECT 1").fetchone()
   ScanHistory(history_path).list_scans(limit=1)
   return {"status":"ok","checks":{"platform_database":"ok","scan_history":"ok"}}
  except Exception:
   app.logger.exception("health check failed")
   return {"status":"degraded","checks":{"database":"error"}},503
 @app.get("/metrics")
 def metrics():
  token=os.environ.get("AST_METRICS_TOKEN","")
  supplied=request.headers.get("Authorization","")
  if not token or not hmac.compare_digest(supplied,"Bearer "+token):abort(401)
  with ScanHistory(history_path).connect() as db:
   rows=db.execute("SELECT status,COUNT(*) AS n FROM scans GROUP BY status").fetchall()
   totals={str(row["status"]):int(row["n"]) for row in rows}
   recent=db.execute("SELECT started_at,finished_at FROM scans WHERE finished_at IS NOT NULL ORDER BY started_at DESC LIMIT 500").fetchall()
  lines=["# HELP asm_scans_total Scan runs grouped by terminal/current status.","# TYPE asm_scans_total gauge"]
  for status,count in sorted(totals.items()):
   safe=_prometheus_label_value(status)
   lines.append(f'asm_scans_total{{status="{safe}"}} {count}')
  durations=[]
  for row in recent:
   try:
    start=datetime.fromisoformat(row["started_at"]);end=datetime.fromisoformat(row["finished_at"])
    durations.append(max(0.0,(end-start).total_seconds()))
   except (TypeError,ValueError):continue
  lines.extend(["# HELP asm_scan_duration_seconds_recent_mean Mean duration of the most recent 500 completed scans.","# TYPE asm_scan_duration_seconds_recent_mean gauge",f"asm_scan_duration_seconds_recent_mean {sum(durations)/len(durations) if durations else 0:.3f}","# HELP asm_scan_duration_seconds_recent_count Number of scans in the recent duration window.","# TYPE asm_scan_duration_seconds_recent_count gauge",f"asm_scan_duration_seconds_recent_count {len(durations)}"])
  return app.response_class("\n".join(lines)+"\n",mimetype="text/plain; version=0.0.4")
 @app.route("/login",methods=["GET","POST"])
 def login():
  if request.method=="POST":
   username=request.form.get("username","").strip()
   source=request.remote_addr or "unknown"
   identities=[hashlib.sha256(("account:"+username.casefold()).encode()).hexdigest(),
               hashlib.sha256(("source:"+source).encode()).hexdigest(),
               hashlib.sha256(("pair:"+username.casefold()+"|"+source).encode()).hexdigest()]
   if any(login_is_locked(identity,db_path) for identity in identities):
    flash("Sign-in temporarily unavailable. Try again later.")
    return render_template_string(LOGIN),429
   with connect(db_path) as db:row=db.execute("SELECT * FROM users WHERE username=? AND active=1",(username,)).fetchone()
   valid=bool(row and check_password_hash(row["password_hash"],request.form.get("password","")))
   if valid:
    try:valid=verify_totp(row["id"],request.form.get("otp",""),db_path) or verify_recovery_code(row["id"],request.form.get("otp",""),db_path)
    except RuntimeError:
     app.logger.exception("MFA configuration error");valid=False
   if valid:
    for identity in identities:clear_login_failures(identity,db_path)
    session.clear();session["user_id"]=row["id"];session["session_epoch"]=row["session_epoch"];session.permanent=True
    with connect(db_path) as db:db.execute("UPDATE users SET last_login=? WHERE id=?",(datetime.now(timezone.utc).isoformat(),row["id"]))
    audit(username,"login","user",username,path=db_path);return redirect(url_for("dashboard"))
   for identity in identities:record_login_failure(identity,db_path)
   audit(username or "unknown","login_failed","user",username or None,path=db_path);flash("Invalid username, password or authenticator code.")
  return render_template_string(LOGIN)
 @app.route("/password-reset/request",methods=["GET","POST"])
 def password_reset_request():
  if request.method=="POST":
   username=request.form.get("username","").strip()
   source=request.remote_addr or "unknown"
   reset_identities=[
    hashlib.sha256(("reset-account:"+username.casefold()).encode()).hexdigest(),
    hashlib.sha256(("reset-source:"+source).encode()).hexdigest(),
   ]
   if not any(password_reset_is_locked(identity,db_path) for identity in reset_identities):
    for identity in reset_identities:record_password_reset_attempt(identity,db_path)
    with connect(db_path) as db:
     row=db.execute("SELECT id,email FROM users WHERE username=? AND active=1",(username,)).fetchone()
    if row and row["email"]:
     try:
      token=issue_password_reset(row["id"],db_path)
      send_password_reset_email(row["email"],token)
      audit("self-service","password_reset_requested","user",row["id"],path=db_path)
     except Exception:
      # Do not expose account existence, SMTP details, or reset tokens to the requester.
      app.logger.warning("password reset delivery failed")
   flash("If the account is eligible, a password reset link will be sent.")
   return redirect(url_for("login"))
  return render_template_string(RESET_REQUEST)

 @app.route("/password-reset/<token>",methods=["GET","POST"])
 def password_reset(token):
  if request.method=="POST":
   password=request.form.get("password","")
   if password!=request.form.get("confirm_password",""):
    flash("Passwords do not match.")
    return render_template_string(RESET_FORM),400
   try:
    consume_password_reset(token,password,generate_password_hash,db_path)
    session.clear()
    audit("self-service","password_reset_completed","user",None,path=db_path)
    flash("Password reset successful. Sign in with your new password.")
    return redirect(url_for("login"))
   except ValueError:
    flash("This reset link is invalid or has expired.")
    return render_template_string(RESET_FORM),400
  return render_template_string(RESET_FORM)

 @app.post("/logout")
 @login_required
 def logout():
  audit(g.asm_user["username"],"logout","user",g.asm_user["id"],path=db_path);session.clear();return redirect(url_for("login"))
 @app.get("/")
 @login_required
 def dashboard():
  user=g.asm_user;scans=ScanHistory(history_path).list_scans(limit=20);items=list_work_items(db_path,limit=200)
  try:
   import json
   inventory=json.loads(inventory_path.read_text(encoding="utf-8"));assets=inventory.get("assets",[])
  except (OSError,ValueError):assets=[]
  return render_template_string(PAGE,user=user,scans=scans,items=items,assets=assets,
   open_items=sum(x["status"] not in ("resolved","dismissed") for x in items),
   high_items=sum(x["risk_score"]>=70 and x["status"] not in ("resolved","dismissed") for x in items),statuses=sorted(STATUSES))
 @app.post("/work-items/<int:item_id>")
 @login_required
 def update_item(item_id):
  if g.asm_user["role"] not in ("admin","analyst"):abort(403)
  try:update_work_item(item_id,status=request.form.get("status"),assigned_to=request.form.get("assigned_to"),
   due_date=request.form.get("due_date"),actor=g.asm_user["username"],path=db_path)
  except (ValueError,LookupError) as exc:abort(400,str(exc))
  flash("Work item updated.");return redirect(url_for("dashboard"))
 return app
def main():
 load_dotenv()
 p=argparse.ArgumentParser(description="Manage ASM web users and serve the authenticated console")
 sub=p.add_subparsers(dest="command",required=True);sub.add_parser("init-db")
 u=sub.add_parser("create-user");u.add_argument("--username",required=True);u.add_argument("--role",choices=["admin","analyst","viewer"],default="viewer");u.add_argument("--email")
 m=sub.add_parser("mfa-enroll");m.add_argument("--username",required=True)
 sub.add_parser("mfa-key")
 rt=sub.add_parser("password-reset-token");rt.add_argument("--username",required=True)
 sub.add_parser("password-reset")
 s=sub.add_parser("serve");s.add_argument("--config");a=p.parse_args();db=os.environ.get("AST_PLATFORM_DB","reports/platform.sqlite3")
 if a.command=="init-db":init_auth_schema(db);print("Initialized platform and authentication databases.")
 elif a.command=="create-user":
  import getpass
  pw=getpass.getpass("New password (minimum 14 characters): ");confirm=getpass.getpass("Confirm password: ")
  if pw!=confirm:p.error("passwords do not match")
  create_user(a.username,pw,generate_password_hash,a.role,db,email=a.email);print("Created "+a.role+" user "+a.username)
 elif a.command=="mfa-key":
  from cryptography.fernet import Fernet
  print(Fernet.generate_key().decode())
 elif a.command=="mfa-enroll":
  try:
   uri,codes=enroll_totp(a.username,db)
   print("Add this provisioning URI to an authenticator app:\n"+uri)
   print("Store these one-time recovery codes securely; they are shown only once:\n"+"\n".join(codes))
  except (RuntimeError,LookupError) as exc:p.error(str(exc))
 elif a.command=="password-reset-token":
  with connect(db) as conn:row=conn.execute("SELECT id FROM users WHERE username=? AND active=1",(a.username,)).fetchone()
  if not row:p.error("active user not found")
  print("Deliver this one-time token to the user through an approved secure channel (expires in 30 minutes):\n"+issue_password_reset(row["id"],db))
 elif a.command=="password-reset":
  import getpass
  token=getpass.getpass("One-time reset token: ");pw=getpass.getpass("New password (minimum 14 characters): ");confirm=getpass.getpass("Confirm new password: ")
  if pw!=confirm:p.error("passwords do not match")
  try:consume_password_reset(token,pw,generate_password_hash,db);print("Password reset successful.")
  except ValueError as exc:p.error(str(exc))
 else:
  app=create_app(a.config);app.run(host=os.environ.get("AST_WEB_HOST","127.0.0.1"),port=int(os.environ.get("AST_WEB_PORT","8000")),debug=False)
if __name__=="__main__":main()
