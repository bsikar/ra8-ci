// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

// hostOSAScopePins states, for the scopes that pin one, the host OS every
// agent of that class runs. It is read out of the dispatch rule the server
// applies to an authenticated agent (store.agentForCertificate): a runner or a
// linux-vm agent whose declared OS is not linux is denied, and so is a
// windows-vm agent whose declared OS is not windows. Those two refusals are
// the whole mapping; restating them here is what lets a catalog rule see it.
//
// The other three scopes pin nothing and are deliberately absent. Both
// safe-local scopes run wherever the agent already is, and the claim filter
// picks tasks by the host's own OS (store.ClaimAgentTask asks
// definition.SupportsOS(facts.OS)), so either OS is a real answer there. A hil
// task reaches a board through the board commons rather than a host class, and
// the catalog states nothing that would settle which OS drives it.
var hostOSAScopePins = map[string]string{
	"runner":     "linux",
	"linux-vm":   "linux",
	"windows-vm": "windows",
}

// HostOSAScopePins returns the host OS a scope pins, if it pins one.
func HostOSAScopePins(scope string) (string, bool) {
	goos, pinned := hostOSAScopePins[scope]
	return goos, pinned
}
