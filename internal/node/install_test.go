package node

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

// stub writes an executable shell script into dir.
func stub(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// TestInstallScripts runs the install script, then the uninstall script,
// against a server, with the system commands (id, uname, systemctl,
// useradd, chown, userdel) stubbed and every file under a temporary root.
// The served binary is a stand-in that writes the credential on enrol.
func TestInstallScripts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell")
	}
	for _, tool := range []string{"sh", "curl", "awk", "install"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not found")
		}
	}
	e := setup(t)
	root, bin, tmp := t.TempDir(), t.TempDir(), t.TempDir()
	fake := filepath.Join(tmp, "tlswatch")
	stub(t, tmp, "tlswatch", `[ "$1 $2 $5" = "node enrol -data" ] || exit 9
case "$*" in *-token*) exit 8 ;; esac
printf 'cred-%s\n' "$TLSWATCH_NODE_TOKEN" >"$6/credential"
echo "Enrolled with $4"`)
	e.disp.Executable = func() (string, error) { return fake, nil }
	fakeBytes, _ := os.ReadFile(fake)
	e.release(t, true, map[string][]byte{e.ownAsset(): fakeBytes})
	log := filepath.Join(tmp, "calls.log")
	stub(t, bin, "id", `case "$1" in -u) echo 0 ;; -gn) echo tlswatch-node ;; *) [ -e "`+tmp+`/user" ] ;; esac`)
	stub(t, bin, "uname", `case "$1" in -s) echo Linux ;; -m) echo x86_64 ;; esac`)
	stub(t, bin, "systemctl", `echo "systemctl $*" >>"`+log+`"; [ "$1" != is-active ]`)
	stub(t, bin, "useradd", `echo "useradd $*" >>"`+log+`"; touch "`+tmp+`/user"`)
	stub(t, bin, "userdel", `echo "userdel $*" >>"`+log+`"; rm -f "`+tmp+`/user"`)
	stub(t, bin, "chown", `echo "chown $*" >>"`+log+`"`)
	env := append(os.Environ(), "TLSWATCH_INSTALL_ROOT="+root, "PATH="+bin+":"+os.Getenv("PATH"))

	_, tok, err := e.core.CreateNode(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	// The stub uname says linux/amd64; the script asks for the platform
	// this test server serves from its own binary instead.
	installer := func(tok string) string {
		return strings.Replace(InstallScript(e.srv.URL, tok), `URL="$SERVER/agent/v1/download/$OS/$ARCH"`,
			`URL="$SERVER/agent/v1/download/`+OwnPlatform()+`"`, 1)
	}
	// curl and wget write their command lines down, which any user of the
	// machine can read in the process list.
	argv := filepath.Join(tmp, "argv.log")
	for _, tool := range []string{"curl", "wget"} {
		if p, err := exec.LookPath(tool); err == nil {
			stub(t, bin, tool, `echo "`+tool+` $*" >>"`+argv+`"; exec `+p+` "$@"`)
		}
	}
	// The link an older install made from the PATH goes.
	if err := os.MkdirAll(filepath.Join(root, "/usr/local/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/var/lib/tlswatch-node/bin/tlswatch", filepath.Join(root, "/usr/local/bin/tlswatch")); err != nil {
		t.Fatal(err)
	}
	script := installer(tok)
	cmd := exec.Command("sh", "-s")
	cmd.Stdin, cmd.Env = strings.NewReader(script), env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("install script: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "Connected to "+e.srv.URL) {
		t.Errorf("no closing line:\n%s", out)
	}
	if b, _ := os.ReadFile(argv); !strings.Contains(string(b), "curl ") || strings.Contains(string(b), tok) {
		t.Errorf("the install token on curl's command line:\n%s", b)
	}
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		return string(b)
	}
	if got := read("/var/lib/tlswatch-node/credential"); got != "cred-"+tok+"\n" {
		t.Errorf("credential: %q", got)
	}
	if got := read("/var/lib/tlswatch-node/bin/tlswatch"); !strings.Contains(got, "node enrol") {
		t.Errorf("binary not installed: %q", got)
	}
	if got := read("/etc/tlswatch-node.env"); !strings.Contains(got, "TLSWATCH_NODE_SERVER="+e.srv.URL) {
		t.Errorf("env file: %q", got)
	}
	unit := read("/etc/systemd/system/tlswatch-node.service")
	for _, want := range []string{"User=tlswatch-node", "ExecStart=/var/lib/tlswatch-node/bin/tlswatch node", "Restart=always",
		"NoNewPrivileges=yes", "ProtectSystem=strict", "ReadWritePaths=/var/lib/tlswatch-node"} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %s:\n%s", want, unit)
		}
	}
	// No link from root's PATH to a binary the node's user owns.
	if _, err := os.Lstat(filepath.Join(root, "/usr/local/bin/tlswatch")); err == nil {
		t.Error("/usr/local/bin/tlswatch was linked")
	}
	if fi, err := os.Stat(filepath.Join(root, "/var/lib/tlswatch-node")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("data directory mode: %v %v", fi, err)
	}
	calls, _ := os.ReadFile(log)
	for _, want := range []string{"useradd --system", "chown -R tlswatch-node:tlswatch-node", "systemctl enable tlswatch-node.service", "systemctl restart tlswatch-node.service"} {
		if !strings.Contains(string(calls), want) {
			t.Errorf("no %q in:\n%s", want, calls)
		}
	}

	// Stopped even when systemd does not report it active (waiting to be
	// restarted), and root owns the data directory before writing into it.
	if c := string(calls); !strings.Contains(c, "systemctl stop tlswatch-node.service") {
		t.Errorf("the service was not stopped:\n%s", c)
	} else if i, j := strings.Index(c, "chown -hR 0:0 "+root+"/var/lib/tlswatch-node"), strings.Index(c, "chown -R tlswatch-node"); i < 0 || i > j {
		t.Errorf("the data directory was not taken back before the install:\n%s", c)
	}

	// Installed again over a data directory in which the node's user left
	// links: root writes through none of them.
	elsewhere := t.TempDir()
	victim := filepath.Join(elsewhere, "shadow")
	if err := os.WriteFile(victim, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(elsewhere, "tlswatch.prev"), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(root, "/var/lib/tlswatch-node")
	if err := os.RemoveAll(filepath.Join(data, "bin")); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"bin": elsewhere, "credential.new": victim, "update.json": victim} {
		if err := os.Symlink(target, filepath.Join(data, link)); err != nil {
			t.Fatal(err)
		}
	}
	_, tokAgain, _ := e.core.CreateNode(context.Background(), "admin")
	cmd = exec.Command("sh", "-s")
	cmd.Stdin, cmd.Env = strings.NewReader(installer(tokAgain)), env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("install script again: %v\n%s", err, out)
	}
	if fi, err := os.Lstat(filepath.Join(data, "bin")); err != nil || !fi.IsDir() {
		t.Errorf("bin is not a directory: %v %v", fi, err)
	}
	if _, err := os.Lstat(filepath.Join(elsewhere, "tlswatch")); err == nil {
		t.Error("the binary was written through a link")
	}
	if _, err := os.Stat(filepath.Join(elsewhere, "tlswatch.prev")); err != nil {
		t.Error("a file was removed through a link")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep\n" {
		t.Errorf("a file was written through a link: %q", b)
	}
	if _, err := os.Lstat(filepath.Join(data, "credential.new")); err == nil {
		t.Error("credential.new left behind")
	}
	if got := read("/var/lib/tlswatch-node/credential"); got != "cred-"+tokAgain+"\n" {
		t.Errorf("credential after the second install: %q", got)
	}

	// A corrupt download is refused.
	_, tok2, _ := e.core.CreateNode(context.Background(), "admin")
	bad := strings.Replace(installer(tok2), `[ "$GOT" = "$WANT" ]`, `[ "$GOT" = "0$WANT" ]`, 1)
	cmd = exec.Command("sh", "-s")
	cmd.Stdin, cmd.Env = strings.NewReader(bad), env
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "corrupt") {
		t.Errorf("a checksum mismatch was not refused:\n%s", out)
	}

	// With wget instead of curl: the token is not on its command line
	// either, and it is not sent on to where the server redirects (GitHub).
	if _, err := exec.LookPath("wget"); err == nil {
		var leaked atomic.Bool
		rel, _ := url.Parse(e.disp.Releases)
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				leaked.Store(true)
			}
			httputil.NewSingleHostReverseProxy(rel).ServeHTTP(w, r)
		}))
		defer proxy.Close()
		e.disp.Releases = proxy.URL
		// Its own binary is not the released one: the download redirects.
		other := filepath.Join(tmp, "other")
		stub(t, tmp, "other", "exit 7")
		e.disp.Executable = func() (string, error) { return other, nil }
		_ = os.Remove(argv)
		_, tok3, _ := e.core.CreateNode(context.Background(), "admin")
		cmd = exec.Command("sh", "-s")
		cmd.Stdin = strings.NewReader(strings.Replace(installer(tok3), "if command -v curl >/dev/null 2>&1; then", "if false; then", 1))
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("install script with wget: %v\n%s", err, out)
		}
		if got := read("/var/lib/tlswatch-node/credential"); got != "cred-"+tok3+"\n" {
			t.Errorf("credential with wget: %q", got)
		}
		if b, _ := os.ReadFile(argv); !strings.Contains(string(b), "wget ") || strings.Contains(string(b), tok3) {
			t.Errorf("the install token on wget's command line:\n%s", b)
		}
		if leaked.Load() {
			t.Error("wget sent the install token on to the release download")
		}
	}

	cmd = exec.Command("sh", "-s")
	cmd.Stdin, cmd.Env = strings.NewReader(UninstallScript(e.srv.URL)), env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("uninstall script: %v\n%s", err, out)
	}
	for _, p := range []string{"/var/lib/tlswatch-node", "/etc/tlswatch-node.env", "/etc/systemd/system/tlswatch-node.service", "/usr/local/bin/tlswatch"} {
		if _, err := os.Lstat(filepath.Join(root, p)); err == nil {
			t.Errorf("%s left behind", p)
		}
	}
	calls, _ = os.ReadFile(log)
	if !strings.Contains(string(calls), "systemctl disable --now tlswatch-node.service") || !strings.Contains(string(calls), "userdel tlswatch-node") {
		t.Errorf("uninstall calls:\n%s", calls)
	}
}

// Run as a normal user (sudo before curl instead of before sh), the
// script stops at once and prints the command as it should be.
func TestInstallScriptNotRoot(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not found")
	}
	bin := t.TempDir()
	stub(t, bin, "id", `echo 1000`)
	script := InstallScript("https://tlswatch.example.nl", "tok123")
	cmd := exec.Command("sh", "-s")
	cmd.Stdin, cmd.Env = strings.NewReader(script), append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatal("ran as a normal user")
	}
	if want := "printf 'Authorization: Bearer %s\\n' tok123 | curl -fsSL -H @- https://tlswatch.example.nl/agent/v1/install | sudo sh"; !strings.Contains(string(out), want) {
		t.Fatalf("no corrected command in:\n%s", out)
	}
	cmd = exec.Command("sh", "-s")
	cmd.Stdin, cmd.Env = strings.NewReader(UninstallScript("https://tlswatch.example.nl")), append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	if out, _ := cmd.CombinedOutput(); !strings.Contains(string(out), "/agent/v1/uninstall | sudo sh") {
		t.Fatalf("uninstall: no corrected command in:\n%s", out)
	}
}

// A server URL with shell syntax in it (one stored before the base URL was
// held to a plain character set, or a host taken from a request) is text
// in the scripts and one word in the commands, never run.
func TestScriptsQuoteTheServer(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not found")
	}
	dir := t.TempDir()
	mark := filepath.Join(dir, "ran")
	evil := "https://h/$(touch " + mark + ")`touch " + mark + "`'; touch " + mark + "; '"
	bin := t.TempDir()
	stub(t, bin, "id", `echo 1000`)
	for name, script := range map[string]string{"install": InstallScript(evil, "tok123"), "uninstall": UninstallScript(evil)} {
		cmd := exec.Command("sh", "-s")
		cmd.Stdin, cmd.Env = strings.NewReader(script), append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		_, _ = cmd.CombinedOutput()
		if _, err := os.Stat(mark); err == nil {
			t.Fatalf("%s script ran the server URL", name)
		}
	}
	c := InstallCommands(evil, "tok123", "v1.0.0")
	un := UninstallCommand(evil)
	for _, line := range append(strings.Split(c.Manual, "\n"), c.Script, c.Docker, un) {
		cmd := exec.Command("sh", "-n", "-c", line)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%q: %v %s", line, err, out)
		}
		if strings.Contains(line, "touch") && !strings.Contains(line, `'\''`) {
			t.Errorf("unquoted: %s", line)
		}
	}
	if got := shellArg("https://tlswatch.example.nl/agent/v1/install/abc"); got != "https://tlswatch.example.nl/agent/v1/install/abc" {
		t.Errorf("a plain URL is quoted: %s", got)
	}
}

// The commands on the Add node screen keep the install token off every
// command line, where any user of the machine could read it in the process
// list while the command runs: curl gets it on its standard input and
// docker in its environment.
func TestInstallCommandsKeepTheTokenOffCommandLines(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not found")
	}
	const tok = "tok-4f9a2c"
	c := InstallCommands("https://tlswatch.example.nl", tok, "v1.2.0")
	dir, bin := t.TempDir(), t.TempDir()
	argv, stdin := filepath.Join(dir, "argv.log"), filepath.Join(dir, "stdin.log")
	log := `echo "$(basename "$0") $*" >>"` + argv + `"`
	for _, tool := range []string{"curl", "docker", "sudo", "tr", "awk", "sha256sum", "chmod"} {
		stub(t, bin, tool, log+`; cat >>"`+stdin+`"; echo "env $TLSWATCH_NODE_TOKEN" >>"`+stdin+`"`)
	}
	stub(t, dir, "tlswatch", log)
	for _, cmd := range []string{c.Script, c.Docker, c.Manual} {
		sh := exec.Command("sh", "-c", cmd)
		sh.Dir, sh.Env = dir, append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		sh.Stdin = strings.NewReader("")
		_, _ = sh.CombinedOutput()
	}
	b, _ := os.ReadFile(argv)
	if strings.Count(string(b), "curl ") != 2 || !strings.Contains(string(b), "docker run") || strings.Contains(string(b), tok) {
		t.Errorf("command lines:\n%s", b)
	}
	in, _ := os.ReadFile(stdin)
	if strings.Count(string(in), "Authorization: Bearer "+tok+"\n") != 2 || !strings.Contains(string(in), "env "+tok) {
		t.Errorf("curl's standard input and docker's environment:\n%s", in)
	}
}
