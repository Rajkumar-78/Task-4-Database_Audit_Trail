from app.main import log_step, log_guard, log_approval, run_detail
import uuid

def test_audit_logging_and_redaction():
    run_id = str(uuid.uuid4())
    log_step(run_id,"safe thought","test_action",{"api_key":"abc123","email":"person@example.com"},
             "password=hunter2",50,"success")
    log_guard(run_id,"output_guard","blocked","secret=hidden")
    log_approval(run_id,"draft_email","approved","reviewer@example.com")
    data = run_detail(run_id)
    assert len(data["steps"]) == 1
    step = data["steps"][0]
    assert "[REDACTED]" in step["input"]
    assert "person@example.com" not in step["input"]
    assert "hunter2" not in step["observation"]
    assert len(data["guard_decisions"]) == 1
    assert "[EMAIL_REDACTED]" in data["approvals"][0]["reviewer"]
