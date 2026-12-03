package backup

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/sjoerd305/tlswatch/internal/config"
	"github.com/sjoerd305/tlswatch/internal/db"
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
