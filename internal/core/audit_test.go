package core

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

// Every audit entry also goes to the server log, so a log collector keeps
// a copy outside the database; an entry the database refuses is logged as
// an error and counted, and does not stop the change.
func TestAuditMirroredToLog(t *testing.T) {
	e := newEnv(t)
	var buf bytes.Buffer
	e.svc.Log = slog.New(slog.NewJSONHandler(&buf, nil))
	e.svc.Audit(e.ctx, "admin@example.nl", "target.update", "target 1 Portal", "warn_days=21")
	var line map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &line); err != nil {
		t.Fatalf("%v: %s", err, buf.String())
	}
	if line["msg"] != "audit" || line["user"] != "admin@example.nl" || line["action"] != "target.update" || line["object"] != "target 1 Portal" || line["details"] != "warn_days=21" || line["at"] == nil {
		t.Fatalf("log line: %v", line)
	}
	if e.svc.AuditFailures() != 0 {
		t.Fatal("counted a stored entry as failed")
	}

	buf.Reset()
	if _, err := e.svc.DB.W.Exec("DROP TABLE audit"); err != nil {
		t.Fatal(err)
	}
	e.svc.Audit(e.ctx, "admin@example.nl", "user.delete", "user x", "")
	if e.svc.AuditFailures() != 1 || !strings.Contains(buf.String(), `"level":"ERROR"`) || !strings.Contains(buf.String(), "user.delete") {
		t.Fatalf("refused entry: %d %s", e.svc.AuditFailures(), buf.String())
	}
}
