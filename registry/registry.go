// Package registry is the domain of the registry role: the agent, the
// transitions between its spec states, the errors a refused transition
// reports, and the Store interface that keeps agents, which the sqlite
// package implements. The states and the revocation reason codes come
// from dnsid-go, so this package and every relying party share one
// vocabulary. It imports nothing else of this module, so a registry test
// needs no other package.
package registry
