package web

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/sjoerd305/tlswatch/internal/check"
	"github.com/sjoerd305/tlswatch/internal/probe"
)

// sshListForm is a disallowed list as the forms show it: a checkbox per
// family of check.SSHFamilies, and the names no ticked family covers.
type sshListForm struct {
	Picked []string
	Other  string
}

func sshListFormOf(list []string) sshListForm {
	keys, other := check.SplitSSHList(list)
	return sshListForm{Picked: keys, Other: strings.Join(other, ", ")}
}

// parseSSHListForm reads the ticked families (ssh_family) and the other
// names (ssh_disallowed, separated by commas, spaces or lines) into the
// list they make.
func parseSSHListForm(v url.Values) (sshListForm, []string) {
	other := check.ParseSSHList(v.Get("ssh_disallowed"))
	list := check.SSHFamilyList(v["ssh_family"], other)
	// Shown again as the list splits, so a name typed that a ticked
	// family covers is not repeated under Other names.
	return sshListFormOf(list), list
}

// Summary counts the list as the form shows it: "8 families, 1 name",
// "nothing" for an empty list.
func (l sshListForm) Summary() string {
	n, m := len(l.Picked), len(check.ParseSSHList(l.Other))
	var parts []string
	if n > 0 {
		parts = append(parts, fmt.Sprintf("%d %s", n, plural(n, "family", "families")))
	}
	if m > 0 {
		parts = append(parts, fmt.Sprintf("%d %s", m, plural(m, "name", "names")))
	}
	if len(parts) == 0 {
		return "nothing"
	}
	return strings.Join(parts, ", ")
}

// sshFamilyGroup is one column of checkboxes: the families of one level.
type sshFamilyGroup struct {
	Label    string
	Families []check.SSHFamily
}

func sshFamilyGroups() []sshFamilyGroup {
	var gs []sshFamilyGroup
	for _, f := range check.SSHFamilies {
		if len(gs) == 0 || gs[len(gs)-1].Label != f.Level {
			gs = append(gs, sshFamilyGroup{Label: f.Level})
		}
		gs[len(gs)-1].Families = append(gs[len(gs)-1].Families, f)
	}
	return gs
}

// sshOffered lists what a server offers of a family; algs is the target's
// probe.SSHAlgorithms, or anything else where there is no server to ask.
func sshOffered(f check.SSHFamily, algs any) []string {
	if a, ok := algs.(probe.SSHAlgorithms); ok {
		return f.Offered(a)
	}
	return nil
}
