// Package scripts holds the tests of the server install script,
// scripts/install.sh, and of the systemd unit next to it.
package scripts

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/sjoerd305/tlswatch/internal/node"
)

func readScript(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var pemBlock = regexp.MustCompile(`(?s)-----BEGIN PUBLIC KEY-----\n.*?\n-----END PUBLIC KEY-----\n`)

// The key embedded in the script is the release key built into tlswatch,
// and the floor is the nodes' floor.
func TestInstallScriptReleaseKey(t *testing.T) {
	s := readScript(t)
	block, _ := pem.Decode([]byte(pemBlock.FindString(s)))
	if block == nil {
		t.Fatal("no PEM public key in install.sh")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if pub, ok := k.(ed25519.PublicKey); !ok || !pub.Equal(node.ReleasePublicKey) {
		t.Errorf("install.sh embeds %x, not the release key %x", k, node.ReleasePublicKey)
	}
	if !strings.Contains(s, "\nMIN_RELEASE="+node.MinRelease+"\n") {
		t.Errorf("MIN_RELEASE in install.sh is not node.MinRelease (%s)", node.MinRelease)
	}
}

// fakeReleases serves releases the way GitHub does, under
// /download/<tag>/<file> and /latest/download/<file>, signed with a key of
// the test's own.
type fakeReleases struct {
	t      *testing.T
	dir    string
	priv   ed25519.PrivateKey
	mu     sync.Mutex
	latest string
}

// add publishes a release whose binary is a stand-in: "serve" (run by the
// stubbed systemctl start) writes the version into the database as a
// migration would, and "healthcheck" passes when healthy is set.
func (f *fakeReleases) add(version string, healthy bool, corrupt bool) {
	t := f.t
	dir := filepath.Join(f.dir, version)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	health := "exit 0"
	if !healthy {
		health = "exit 1"
	}
	bin := `#!/bin/sh
R="$TLSWATCH_INSTALL_ROOT"
case "$1" in
version) echo "tlswatch ` + version + `" ;;
serve) echo "schema of ` + version + `" >"$R$TLSWATCH_DB"; echo "wal of ` + version + `" >>"$R$TLSWATCH_DB-wal" ;;
backup) cp "$R$TLSWATCH_DB" "$R$2" && echo "backup written to $2" ;;
healthcheck) ` + health + ` ;;
create-admin) [ "$2 $4" = "-email -out" ] || exit 9; echo "https://tlswatch.example.org/invite?token=t for $3" >"$R$5" ;;
*) exit 7 ;;
esac
`
	asset := "tlswatch-" + version + "-linux-amd64"
	if err := os.WriteFile(filepath.Join(dir, asset), []byte(bin), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(bin))
	if corrupt {
		sum[0] ^= 1
	}
	sums := fmt.Sprintf("%x  %s\n%064x  tlswatch-%s-linux-arm64\n%064x  install.sh\n", sum, asset, 1, version, 2)
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0o644); err != nil {
		t.Fatal(err)
	}
	sig := hex.EncodeToString(ed25519.Sign(f.priv, []byte(sums))) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS.sig"), []byte(sig), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (f *fakeReleases) setLatest(v string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.latest = v
}

func (f *fakeReleases) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	var version, file string
	switch {
	case len(parts) == 3 && parts[0] == "download":
		version, file = parts[1], parts[2]
	case len(parts) == 3 && parts[0] == "latest" && parts[1] == "download":
		f.mu.Lock()
		version, file = f.latest, parts[2]
		f.mu.Unlock()
	default:
		http.NotFound(w, r)
		return
	}
	if strings.Contains(version+file, "..") {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, filepath.Join(f.dir, version, file))
}

func stub(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// openSSL3 reports whether the openssl on the PATH can verify Ed25519.
func openSSL3() bool {
	out, err := exec.Command("openssl", "version").Output()
	if err != nil {
		return false
	}
	return regexp.MustCompile(`^OpenSSL ([3-9]|[1-9][0-9])\.`).Match(out)
}

// TestInstallScript installs, upgrades, fails an upgrade, refuses a
// downgrade and a corrupt or badly signed release, and uninstalls, with
// the system commands (id, uname, systemctl, runuser, useradd, userdel,
// chown, sleep) stubbed and every file under a temporary root.
func TestInstallScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell")
	}
	for _, tool := range []string{"sh", "curl", "awk", "sed", "install"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not found")
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	testKey := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	script := pemBlock.ReplaceAllLiteralString(readScript(t), testKey)

	rel := &fakeReleases{t: t, dir: t.TempDir(), priv: priv}
	srv := httptest.NewServer(rel)
	defer srv.Close()
	rel.add("v0.1.0", true, false)
	rel.add("v0.2.0", true, false)
	rel.add("v0.3.0", true, false)
	rel.add("v0.4.0", false, false)
	rel.add("v0.5.0", true, true)

	root, bin, tmp := t.TempDir(), t.TempDir(), t.TempDir()
	log := filepath.Join(tmp, "calls.log")
	stub(t, bin, "id", `case "$1" in -u) echo 0 ;; -gn) echo tlswatch ;; *) [ -e "`+tmp+`/user" ] ;; esac`)
	stub(t, bin, "uname", `case "$1" in -s) echo Linux ;; -m) echo x86_64 ;; esac`)
	stub(t, bin, "systemctl", `echo "systemctl $*" >>"`+log+`"
case "$1" in start | restart) "$TLSWATCH_INSTALL_ROOT/usr/local/bin/tlswatch" serve ;; esac`)
	stub(t, bin, "runuser", `echo "runuser $1 $2 ${4##*/} $5 $6" >>"`+log+`"; [ "$1 $2 $3" = "-u tlswatch --" ] || exit 9; shift 3; exec "$@"`)
	stub(t, bin, "useradd", `echo "useradd $*" >>"`+log+`"; touch "`+tmp+`/user"`)
	stub(t, bin, "userdel", `echo "userdel $*" >>"`+log+`"; rm -f "`+tmp+`/user"`)
	stub(t, bin, "chown", `echo "chown $*" >>"`+log+`"`)
	stub(t, bin, "sleep", `:`)
	env := append(os.Environ(), "TLSWATCH_INSTALL_ROOT="+root, "TLSWATCH_RELEASES_URL="+srv.URL, "PATH="+bin+":"+os.Getenv("PATH"))

	run := func(script string, args ...string) (string, error) {
		cmd := exec.Command("sh", append([]string{"-s", "--"}, args...)...)
		cmd.Stdin, cmd.Env = strings.NewReader(script), env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	must := func(args ...string) string {
		t.Helper()
		out, err := run(script, args...)
		if err != nil {
			t.Fatalf("install.sh %v: %v\n%s", args, err, out)
		}
		return out
	}
	read := func(p string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		return string(b)
	}
	exists := func(p string) bool {
		_, err := os.Lstat(filepath.Join(root, p))
		return err == nil
	}
	calls := func() string {
		b, _ := os.ReadFile(log)
		_ = os.Remove(log)
		return string(b)
	}
	const db = "/var/lib/tlswatch/tlswatch.db"
	envFile := filepath.Join(root, "/etc/tlswatch.env")

	// First install of the newest release, with an admin.
	rel.setLatest("v0.2.0")
	out := must("--admin-email", "admin@example.org")
	if openSSL3() {
		if !strings.Contains(out, "SHA256SUMS signed by the release key") {
			t.Errorf("signature not reported as checked:\n%s", out)
		}
	} else if !strings.Contains(out, "needs OpenSSL 3") {
		t.Errorf("no word that the signature was not checked:\n%s", out)
	}
	if !strings.Contains(out, "tlswatch v0.2.0 runs and listens on 127.0.0.1:8080") || !strings.Contains(out, "/var/lib/tlswatch/admin-link") {
		t.Errorf("closing lines:\n%s", out)
	}
	if got := read("/usr/local/bin/tlswatch"); !strings.Contains(got, "tlswatch v0.2.0") {
		t.Errorf("binary: %q", got)
	}
	unit, err := os.ReadFile("tlswatch.service")
	if err != nil {
		t.Fatal(err)
	}
	if got := read("/etc/systemd/system/tlswatch.service"); got != string(unit) {
		t.Errorf("the unit the script writes differs from scripts/tlswatch.service:\n%s", got)
	}
	if got := read("/etc/tlswatch.env"); !strings.Contains(got, "\nTLSWATCH_DB=/var/lib/tlswatch/tlswatch.db\n") || !strings.Contains(got, "\n#TLSWATCH_LISTEN=") {
		t.Errorf("env file: %q", got)
	}
	// The env file may hold secrets, so other users cannot read it.
	if fi, err := os.Stat(envFile); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("env file mode: %v %v", fi, err)
	}
	if got := read("/var/lib/tlswatch/admin-link"); !strings.Contains(got, "for admin@example.org") {
		t.Errorf("admin link: %q", got)
	}
	if fi, err := os.Stat(filepath.Join(root, "/var/lib/tlswatch")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("data directory mode: %v %v", fi, err)
	}
	if got := read(db); got != "schema of v0.2.0\n" {
		t.Errorf("database: %q", got)
	}
	c := calls()
	for _, want := range []string{"useradd --system", "chown -R tlswatch:tlswatch /", "runuser -u tlswatch tlswatch create-admin -email",
		"chown root:tlswatch " + envFile, "systemctl daemon-reload", "systemctl enable tlswatch.service", "systemctl start tlswatch.service", "runuser -u tlswatch tlswatch healthcheck"} {
		if !strings.Contains(c, want) {
			t.Errorf("no %q in:\n%s", want, c)
		}
	}
	if strings.Contains(c, "backup") {
		t.Errorf("a first install made a backup:\n%s", c)
	}

	// The same release again changes nothing.
	if out := must(); !strings.Contains(out, "v0.2.0 is installed already") {
		t.Errorf("rerun:\n%s", out)
	}
	calls()

	// An upgrade backs up the database, keeps the env file and swaps the
	// binary; an env file left readable by everyone becomes 0640.
	if err := os.WriteFile(envFile, []byte(read("/etc/tlswatch.env")+"TLSWATCH_WORKERS=4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(envFile, 0o644); err != nil {
		t.Fatal(err)
	}
	rel.setLatest("v0.3.0")
	out = must("--admin-email", "second@example.org")
	if !strings.Contains(out, "upgraded from v0.2.0 to v0.3.0") || !strings.Contains(out, "/var/lib/tlswatch/before-v0.3.0.db") {
		t.Errorf("upgrade output:\n%s", out)
	}
	if !strings.Contains(out, "--admin-email is for a first install") {
		t.Errorf("--admin-email on an upgrade was not declined:\n%s", out)
	}
	if got := read("/var/lib/tlswatch/before-v0.3.0.db"); got != "schema of v0.2.0\n" {
		t.Errorf("backup: %q", got)
	}
	if got := read(db); got != "schema of v0.3.0\n" {
		t.Errorf("database after upgrade: %q", got)
	}
	if !strings.Contains(read("/etc/tlswatch.env"), "TLSWATCH_WORKERS=4") {
		t.Error("the upgrade rewrote the env file")
	}
	if fi, err := os.Stat(envFile); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("env file mode after upgrade: %v %v", fi, err)
	}
	if !strings.Contains(out, "/etc/tlswatch.env was readable by every user") {
		t.Errorf("the tightened env file was not reported:\n%s", out)
	}
	if exists("/usr/local/bin/tlswatch.prev") {
		t.Error("tlswatch.prev left behind")
	}
	c = calls()
	if !strings.Contains(c, "systemctl stop tlswatch.service\nrunuser -u tlswatch tlswatch backup /var/lib/tlswatch/before-v0.3.0.db") {
		t.Errorf("the service was not stopped before the backup:\n%s", c)
	}

	// A release that does not become healthy is rolled back, the database too.
	// The restore runs as the service user: a symbolic link the service
	// user put at the restore name is replaced, not followed by root.
	victim := filepath.Join(tmp, "victim")
	if err := os.WriteFile(victim, []byte("root's file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(root, db+".restore")); err != nil {
		t.Fatal(err)
	}
	out, err = run(script, "--version", "v0.4.0")
	if err == nil || !strings.Contains(out, "so v0.3.0 runs again, on the database from before the upgrade") {
		t.Errorf("failed upgrade: %v\n%s", err, out)
	}
	if got := read("/usr/local/bin/tlswatch"); !strings.Contains(got, "tlswatch v0.3.0") {
		t.Errorf("binary after rollback: %q", got)
	}
	if got := read(db); got != "schema of v0.3.0\n" {
		t.Errorf("database after rollback: %q", got)
	}
	// The old version starts on the restored database with a -wal of its own.
	if got := read(db + "-wal"); got != "wal of v0.3.0\n" {
		t.Errorf("the -wal file of the failed version was kept: %q", got)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "root's file\n" {
		t.Errorf("the restore followed a symbolic link: %q %v", b, err)
	}
	if exists(db + ".restore") {
		t.Error("the restore file was left behind")
	}
	if fi, err := os.Lstat(filepath.Join(root, db)); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Errorf("restored database: %v %v", fi, err)
	}
	c = calls()
	if !strings.Contains(c, "runuser -u tlswatch sh -c umask") || strings.Contains(c, "chown tlswatch:tlswatch "+filepath.Join(root, db)) {
		t.Errorf("the restore did not run as the service user:\n%s", c)
	}

	// An older release, or one below the floor, is refused.
	for v, want := range map[string]string{"v0.2.0": "newer than v0.2.0", "v0.1.0": "installs v0.1.6 and newer"} {
		if out, err := run(script, "--version", v); err == nil || !strings.Contains(out, want) {
			t.Errorf("--version %s: %v\n%s", v, err, out)
		}
	}
	// A corrupt download is refused before anything changes.
	if out, err := run(script, "--version", "v0.5.0"); err == nil || !strings.Contains(out, "corrupt") {
		t.Errorf("a checksum mismatch was not refused: %v\n%s", err, out)
	}
	if out, err := run(script, "--version", "v9.9.9"); err == nil || !strings.Contains(out, "download of") {
		t.Errorf("a missing release: %v\n%s", err, out)
	}
	if out, err := run(script, "--version", "latest"); err == nil || !strings.Contains(out, "takes a release tag") {
		t.Errorf("a malformed version: %v\n%s", err, out)
	}
	if openSSL3() {
		// The unchanged script, with the real release key, refuses a list
		// the test's key signed.
		if out, err := run(readScript(t), "--version", "v0.3.0"); err == nil || !strings.Contains(out, "not signed by the tlswatch release key") {
			t.Errorf("a foreign signature was not refused: %v\n%s", err, out)
		}
	}
	if got := read("/usr/local/bin/tlswatch"); !strings.Contains(got, "tlswatch v0.3.0") {
		t.Errorf("a refused install changed the binary: %q", got)
	}
	calls()

	// Uninstall keeps the data and the env file; purge removes them.
	if out := must("--uninstall"); !strings.Contains(out, "are kept. --purge removes them") {
		t.Errorf("uninstall output:\n%s", out)
	}
	for _, p := range []string{"/usr/local/bin/tlswatch", "/etc/systemd/system/tlswatch.service"} {
		if exists(p) {
			t.Errorf("%s left behind", p)
		}
	}
	for _, p := range []string{db, "/etc/tlswatch.env"} {
		if !exists(p) {
			t.Errorf("--uninstall removed %s", p)
		}
	}
	if c := calls(); !strings.Contains(c, "systemctl disable --now tlswatch.service") || strings.Contains(c, "userdel") {
		t.Errorf("uninstall calls:\n%s", c)
	}
	must("--purge")
	for _, p := range []string{"/var/lib/tlswatch", "/etc/tlswatch.env"} {
		if exists(p) {
			t.Errorf("--purge left %s", p)
		}
	}
	if c := calls(); !strings.Contains(c, "userdel tlswatch") {
		t.Errorf("purge calls:\n%s", c)
	}
}

// Without OpenSSL 3 the script installs on the checksum alone and says so.
func TestInstallScriptWithoutOpenSSL3(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell")
	}
	for _, tool := range []string{"sh", "curl", "awk", "sed", "install"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not found")
		}
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	rel := &fakeReleases{t: t, dir: t.TempDir(), priv: priv}
	srv := httptest.NewServer(rel)
	defer srv.Close()
	rel.add("v0.2.0", true, false)
	rel.setLatest("v0.2.0")
	root, bin, tmp := t.TempDir(), t.TempDir(), t.TempDir()
	stub(t, bin, "openssl", `echo "LibreSSL 3.3.6"`)
	stub(t, bin, "id", `case "$1" in -u) echo 0 ;; -gn) echo tlswatch ;; *) [ -e "`+tmp+`/user" ] ;; esac`)
	stub(t, bin, "uname", `case "$1" in -s) echo Linux ;; -m) echo x86_64 ;; esac`)
	stub(t, bin, "systemctl", `:`)
	stub(t, bin, "runuser", `shift 3; exec "$@"`)
	stub(t, bin, "useradd", `touch "`+tmp+`/user"`)
	stub(t, bin, "chown", `:`)
	stub(t, bin, "sleep", `:`)
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(readScript(t))
	cmd.Env = append(os.Environ(), "TLSWATCH_INSTALL_ROOT="+root, "TLSWATCH_RELEASES_URL="+srv.URL, "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "not checked against the release key: that needs OpenSSL 3 or newer") {
		t.Errorf("%v\n%s", err, out)
	}
}

// Run as a normal user, the script stops at once and prints the command
// as it should be.
func TestInstallScriptNotRoot(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not found")
	}
	bin := t.TempDir()
	stub(t, bin, "id", `echo 1000`)
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(readScript(t))
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "| sudo sh") {
		t.Errorf("%v\n%s", err, out)
	}
}
