import re, sqlite3, uuid
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from pathlib import Path

DB = "audit.db"
app = FastAPI(title="Agent Audit Trail")

def now(): return datetime.now(timezone.utc).isoformat()
def redact(value):
    text = str(value)
    text = re.sub(
        r"""(?i)(['"]?(?:api[_-]?key|password|secret|token)['"]?\s*[:=]\s*)['"]?[^'"]+['"]?""",
        r"\1[REDACTED]",
        text
    )
    text = re.sub(
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        "[EMAIL_REDACTED]",
        text
    )
    return text[:4000]

def db():
    con = sqlite3.connect(DB); con.row_factory = sqlite3.Row; return con

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS agent_steps (
            id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, timestamp TEXT NOT NULL,
            thought TEXT, action TEXT, input TEXT, observation TEXT, tokens INTEGER, status TEXT)""")
        con.execute("""CREATE TABLE IF NOT EXISTS guard_decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, timestamp TEXT NOT NULL,
            guard_name TEXT NOT NULL, decision TEXT NOT NULL, reason TEXT)""")
        con.execute("""CREATE TABLE IF NOT EXISTS approvals (
            id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, timestamp TEXT NOT NULL,
            action TEXT NOT NULL, decision TEXT NOT NULL, reviewer TEXT NOT NULL)""")
init_db()

def log_step(run_id, thought, action, input_data, observation, tokens, status):
    with db() as con:
        con.execute("INSERT INTO agent_steps(run_id,timestamp,thought,action,input,observation,tokens,status) VALUES(?,?,?,?,?,?,?,?)",
                    (run_id,now(),redact(thought),redact(action),redact(input_data),redact(observation),int(tokens),redact(status)))

def log_guard(run_id, guard_name, decision, reason):
    with db() as con:
        con.execute("INSERT INTO guard_decisions(run_id,timestamp,guard_name,decision,reason) VALUES(?,?,?,?,?)",
                    (run_id,now(),redact(guard_name),redact(decision),redact(reason)))

def log_approval(run_id, action, decision, reviewer):
    with db() as con:
        con.execute("INSERT INTO approvals(run_id,timestamp,action,decision,reviewer) VALUES(?,?,?,?,?)",
                    (run_id,now(),redact(action),redact(decision),redact(reviewer)))

@app.post("/runs/demo")
def demo_run():
    run_id = str(uuid.uuid4())
    log_guard(run_id,"input_guard","allow","No unsafe content detected")
    log_step(run_id,"Need to retrieve policy","search_knowledge_base",{"query":"leave policy"},
             "Found policy document [EMAIL_REDACTED]",1200,"success")
    log_step(run_id,"Need reviewer for outbound communication","draft_email",{"to":"person@example.com"},
             "Draft prepared; awaiting approval",900,"awaiting_approval")
    log_approval(run_id,"draft_email","approved","reviewer-1")
    log_step(run_id,"Reviewer approved draft","resume_run",{},"Run completed",300,"success")
    return {"run_id":run_id,"status":"success"}

@app.get("/runs")
def list_runs():
    with db() as con:
        rows = con.execute("SELECT run_id,MIN(timestamp) AS started,COUNT(*) AS steps,MAX(timestamp) AS latest FROM agent_steps GROUP BY run_id ORDER BY started DESC").fetchall()
    return [dict(r) for r in rows]

@app.get("/runs/{run_id}")
def run_detail(run_id: str):
    with db() as con:
        steps = con.execute("SELECT * FROM agent_steps WHERE run_id=? ORDER BY id",(run_id,)).fetchall()
        guards = con.execute("SELECT * FROM guard_decisions WHERE run_id=? ORDER BY id",(run_id,)).fetchall()
        approvals = con.execute("SELECT * FROM approvals WHERE run_id=? ORDER BY id",(run_id,)).fetchall()
    if not steps and not guards and not approvals: raise HTTPException(404,"Run not found")
    return {"run_id":run_id,"steps":[dict(x) for x in steps],
            "guard_decisions":[dict(x) for x in guards],"approvals":[dict(x) for x in approvals]}

@app.get("/runs/{run_id}/pdf")
def export_pdf(run_id: str):
    data = run_detail(run_id)
    path = Path(f"run_{run_id}.pdf")
    c = canvas.Canvas(str(path),pagesize=letter)
    y = 750
    c.drawString(50,y,f"Agent run audit trail: {run_id}"); y -= 30
    for step in data["steps"]:
        line = f"{step['timestamp']} | {step['action']} | {step['status']} | tokens={step['tokens']}"
        c.drawString(50,y,line[:110]); y -= 18
        if y < 60: c.showPage(); y = 750
    c.save()
    return FileResponse(path,media_type="application/pdf",filename=path.name)
