package node

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

//go:embed install.sh
var installScript string

//go:embed uninstall.sh
var uninstallScript string

// Install paths, shared by the install script and uninstall.
const (
	InstallData = "/var/lib/tlswatch-node"
	installEnv  = "/etc/tlswatch-node.env"
	installUnit = "/etc/systemd/system/tlswatch-node.service"
	installLink = "/usr/local/bin/tlswatch"
	installUser = "tlswatch-node"
	serviceName = "tlswatch-node.service"
)

// Image is the container image a node can run from.
const Image = "ghcr.io/sjoerd305/tlswatch"

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// shellArg is s as one shell word: as it is when it holds only characters
// no shell gives a meaning to, as a URL and a token normally do, and quoted
// otherwise, so a command stays readable and is never more than one word.
func shellArg(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~:/@%+,=[]") == "" {
		return s
	}
	return shellQuote(s)
}

// InstallScript is the install script for one token: a fixed template with
// the server URL and the token filled in.
func InstallScript(server, token string) string {
	return strings.NewReplacer("@SERVER_Q@", shellQuote(server), "@TOKEN_Q@", shellQuote(token), "@SERVER@", server).Replace(installScript)
}

// UninstallScript removes a node installed by the script. It needs no
// token, so it also works when the node's binary is gone or broken.
func UninstallScript(server string) string {
	return strings.NewReplacer("@SERVER_Q@", shellQuote(server), "@SERVER@", server).Replace(uninstallScript)
}

// UninstallCommand removes a node from its machine with the script the
// server serves. It runs as root, so it is not the node's own binary: that
// belongs to the node's user, and a compromised node could have changed it.
func UninstallCommand(server string) string {
	return fmt.Sprintf("curl -fsSL %s | sudo sh", shellArg(server+Prefix+"/uninstall"))
}

// Commands are the ways to install a node, as the Add node screen shows them.
type Commands struct {
	Script string // the one command, on a host with systemd; sudo runs the shell, not curl
	Docker string
	Manual string // without systemd or without root
}

// InstallCommands returns the commands for a token on a server of version.
// The Docker command pins the image tag of the server's version, so the
// customer's image routine keeps the node on it.
//
// No command puts the token on a command line, where any user of the
// machine could read it in the process list while the command runs: curl
// reads it as a header from its standard input, written there by printf,
// a shell builtin, and docker takes it from its own environment.
func InstallCommands(server, token, version string) Commands {
	tag := "latest"
	if IsRelease(version) {
		tag = version
	}
	srv, tok := shellArg(server), shellArg(token)
	header := fmt.Sprintf("printf 'Authorization: Bearer %%s\\n' %s | curl -fsSL -H @-", tok)
	return Commands{
		Script: fmt.Sprintf("%s %s | sudo sh", header, shellArg(server+Prefix+"/install")),
		Docker: fmt.Sprintf("TLSWATCH_NODE_TOKEN=%s docker run -d --name tlswatch-node --restart unless-stopped -v tlswatch-node:/data -e TLSWATCH_NODE_TOKEN %s:%s node -server %s",
			tok, Image, tag, srv),
		Manual: fmt.Sprintf("%[4]s -D headers -o tlswatch %[1]s\n"+
			"tr -d '\\r' <headers | awk 'tolower($1)==\"x-tlswatch-sha256:\" {print $2 \"  tlswatch\"}' | sha256sum -c && chmod +x tlswatch\n"+
			"TLSWATCH_NODE_TOKEN=%[3]s ./tlswatch node enrol -server %[2]s -data ./tlswatch-node\n"+
			"./tlswatch node -server %[2]s -data ./tlswatch-node", shellArg(server+Prefix+"/download/linux/amd64"), srv, tok, header),
	}
}

// Uninstall stops the node's service and removes what the install script
// put in place: the unit, the settings file, the link, the data directory
// with the credential, and the system user.
func Uninstall(out func(string)) error {
	if os.Geteuid() != 0 {
		return errors.New("run this as root: sudo tlswatch node uninstall")
	}
	run := func(name string, args ...string) {
		if p, err := exec.LookPath(name); err == nil {
			// #nosec G204 -- fixed commands with fixed arguments
			if b, err := exec.Command(p, args...).CombinedOutput(); err != nil {
				out(fmt.Sprintf("%s %s: %v %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(b))))
			}
		}
	}
	run("systemctl", "disable", "--now", serviceName)
	for _, p := range []string{installUnit, installEnv} {
		if err := os.Remove(p); err == nil {
			out("removed " + p)
		}
	}
	run("systemctl", "daemon-reload")
	if dst, err := os.Readlink(installLink); err == nil && strings.HasPrefix(filepath.Clean(dst), InstallData+"/") {
		if err := os.Remove(installLink); err == nil {
			out("removed " + installLink)
		}
	}
	if err := os.RemoveAll(InstallData); err != nil {
		return err
	}
	out("removed " + InstallData)
	if exec.Command("id", installUser).Run() == nil { // #nosec G204 -- fixed command
		run("userdel", installUser)
		out("removed the user " + installUser)
	}
	out("The node is removed from this machine. Delete it in tlswatch under Settings › Nodes.")
	return nil
}
