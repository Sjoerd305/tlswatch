package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sjoerd305/tlswatch/internal/config"
	"github.com/sjoerd305/tlswatch/internal/db"
	"github.com/sjoerd305/tlswatch/internal/usererr"
)

// A credential a build before sealing contexts stored without one does
// not open in normal use; the upgrade at start re-seals it with its place
// once, and writes nothing when there is nothing to upgrade.
func TestUpgradeSealed(t *testing.T) {
	ctx := context.Background()
	d, err := db.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	k := key(t, 7)
	b, _ := json.Marshal(k.Seal("", []byte("ct-key")))
	if _, err := d.W.ExecContext(ctx, "INSERT INTO settings(key, value) VALUES('ct.api_key', ?)", string(b)); err != nil {
		t.Fatal(err)
	}
	if st, _ := config.NewStore(d, k).Get(ctx); st.CT.APIKey != "" || !st.CT.KeyUnreadable {
		t.Fatalf("a value without a context opened in normal use: %+v", st.CT)
	}
	n, err := UpgradeSealed(ctx, d, k)
	if err != nil || n != 1 {
		t.Fatalf("upgrade: %d %v", n, err)
	}
	if st, _ := config.NewStore(d, k).Get(ctx); st.CT.APIKey != "ct-key" {
		t.Fatalf("after the upgrade: %+v", st.CT)
	}
	var before, after string
	_ = d.R.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = 'ct.api_key'").Scan(&before)
	if n, err := UpgradeSealed(ctx, d, k); err != nil || n != 0 {
		t.Fatalf("second upgrade: %d %v", n, err)
	}
	_ = d.R.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = 'ct.api_key'").Scan(&after)
	if before != after {
		t.Fatal("an upgrade with nothing to do re-sealed the value")
	}
}

// A backup whose database holds a trigger or view tlswatch does not create
// is refused before anything of it runs; one with only tlswatch's own
// triggers restores.
func TestRestoreRefusesForeignTriggers(t *testing.T) {
	ctx := context.Background()
	k := key(t, 'a')
	for name, extra := range map[string]string{
		"new trigger":     "CREATE TRIGGER evil AFTER INSERT ON sessions BEGIN UPDATE users SET role = 'admin'; END",
		"changed trigger": "DROP TRIGGER targets_ins; CREATE TRIGGER targets_ins AFTER INSERT ON targets BEGIN UPDATE users SET role = 'admin'; END",
		"view":            "CREATE VIEW v AS SELECT * FROM users",
	} {
		src := source(t, k, "admin")
		exec(t, src, extra)
		res, err := Open(ctx, bytes.NewReader(write(t, src, k)), fileDB(t), k, pass)
		if err == nil {
			err = fileDB(t).Restore(ctx, res.Path, nil)
			res.Close()
		}
		if msg, ok := usererr.Message(err); !ok || !strings.Contains(msg, "does not create") {
			t.Errorf("%s: %v", name, err)
		}
	}
	src := source(t, k, "admin")
	res, err := Open(ctx, bytes.NewReader(write(t, src, k)), fileDB(t), k, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	if err := fileDB(t).Restore(ctx, res.Path, nil); err != nil {
		t.Fatalf("a plain backup: %v", err)
	}
}
