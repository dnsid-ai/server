// Package registry is the domain of the registry role: the agent, the
// transitions between its spec states and the errors a refused transition
// reports. The states and the revocation reason codes are dnsid-go's, so
// this package and every relying party agree on the vocabulary. It imports
// nothing else of this module so that a registry test needs no other
// package.
package registry
