// Package scenarios is the catalogue of conformance scenarios: what a
// DNSid registry is asked to do, written against the conformance harness.
// It may import dnsid-go, since that is how a relying party reads a
// registry's record, but never server or registry code: the scenarios are
// a black-box test and define their own view of the wire.
//
// cmd/dnsid-conformance is the integration point that hands All to the
// harness.
package scenarios

import "github.com/dnsid-ai/server/conformance"

// All returns a fresh catalogue of every scenario. Each call builds new
// scenarios so the state their steps share through closures starts empty.
func All() []*conformance.Scenario {
	return []*conformance.Scenario{
		recordPublished(),
		kuOperationalKey(),
		ekEntityKey(),
		suStatus(),
		logCheckpoint(),
		logTiles(),
		logIssuanceEntry(),
		serverHealth(),
		agentRegister(),
		agentChallenge(),
		agentJWKS(),
		identityRecord(),
		apiKeys(),
		agentReject(),
		agentEvents(),
		agentLifecycle(),
		listAgentsScenario(),
		agentRetirement(),
		keyRotation(),
		oidcDiscovery(),
		oidcTokenExchange(),
		selfManagedRegister(),
		selfManagedVerify(),
		tlogIssuance(),
	}
}
