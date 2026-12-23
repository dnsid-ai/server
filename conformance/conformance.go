// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package conformance is a black-box runner that exercises a registry over
// HTTP and DNS and reports whether it behaves as a DNSid registry. It is the
// acceptance gate for this server and the compatibility test for any
// other implementation, so it never imports server code: the scenarios
// are Gherkin feature files run under godog, and the step definitions
// play the agent with dnsid-go, the way a client does.
//
// Features holds the feature files, one directory per suite. Steps binds
// their sentences to code. cmd/dnsid-conformance hands both to godog,
// with the target and, for the spec suite, the agent's record on it.
package conformance

import (
	"context"
	"embed"
	"fmt"

	"github.com/cucumber/godog"
)

// Features holds every feature file of the catalogue under
// features/<suite>/, one file per feature, named after it.
//
//go:embed features
var Features embed.FS

// corpus holds the request fixtures under testdata/requests, which the
// step "it registers with the payload" posts as the file holds them.
// testdata/README.md describes each file.
//
//go:embed testdata/requests
var corpus embed.FS

// Suite is a named group of scenarios a registry implementation adopts as
// a unit: spec for what the draft requires, the others for compatibility
// with this server's reference contract. A suite's feature files are the
// directory of its name under Features.
type Suite string

// The suites, in the order a target adopts them. docs/conformance.md says
// what each covers and what it needs.
const (
	SuiteSpec        Suite = "spec"
	SuiteCore        Suite = "core"
	SuiteAuth        Suite = "auth"
	SuiteLifecycle   Suite = "lifecycle"
	SuiteOIDC        Suite = "oidc"
	SuiteTLogWrite   Suite = "tlog-write"
	SuiteSelfManaged Suite = "self-managed"
)

// Suites lists every suite in the order a target adopts them.
var Suites = []Suite{
	SuiteSpec,
	SuiteCore,
	SuiteAuth,
	SuiteLifecycle,
	SuiteOIDC,
	SuiteTLogWrite,
	SuiteSelfManaged,
}

// Path is the suite's directory under Features.
func (s Suite) Path() string {
	return "features/" + string(s)
}

// Steps binds every sentence the feature files use to the code that plays
// the agent. godog calls it once per scenario, so the state the steps
// share starts empty each time. The target comes from the context, put
// there with WithTarget as godog's DefaultContext.
func Steps(sc *godog.ScenarioContext) {
	w := &world{}
	sc.Before(func(ctx context.Context, s *godog.Scenario) (context.Context, error) {
		return WithTarget(ctx, TargetFrom(ctx).forSuite(s.Uri)), nil
	})
	sc.After(w.releaseApex)

	sc.Given(`^the runner has a DNS resolver$`, w.hasResolver)
	sc.Given(`^the runner holds a fresh operational key$`, w.freshKey)
	sc.Given(`^the runner holds the agent's _dnsid record$`, w.holdsRecord)
	sc.Given(`^the runner has learned the operational key the record names$`, w.learnedOperationalKey)
	sc.Given(`^it strips the kid from that key$`, w.stripKID)
	sc.Given(`^it has registered a managed agent with that key$`, w.registered)
	sc.Given(`^the runner was told a zone the registry holds$`, w.toldApexZone)
	sc.Given(`^the runner was told the registry's token$`, w.toldToken)
	sc.Given(`^the runner was told the registry's admin token$`, w.toldAdminToken)
	sc.Given(`^it holds the ISSUANCE entry its registration carried$`, w.holdsCarriedEntry)
	sc.Given(`^it has activated that agent through its ISSUANCE entry$`, w.activated)
	sc.Given(`^it has registered a second managed agent with a fresh key$`, w.registeredSecond)
	sc.Given(`^it has revoked that agent with the reason "([^"]+)"$`, w.hasRevoked)
	sc.Given(`^it has cancelled that agent$`, w.hasCancelled)
	sc.Given(`^it has retired that agent$`, w.hasRetired)
	sc.Given(`^the runner holds a second fresh operational key as the new key$`, w.holdNewKey)
	sc.Given(`^the runner holds a fresh (ES256|EdDSA) operational key$`, w.freshKeyOf)
	sc.Given(`^it has prepared a rotation to the new key$`, w.hasPreparedRotation)
	sc.Given(`^it has prepared a second rotation to a third key$`, w.hasPreparedSecondRotation)

	sc.When(`^the runner reads (/\S+)$`, w.read)
	sc.When(`^the runner reads (/\S+) with no credential$`, w.readWithNoCredential)
	sc.When(`^the runner reads (/\S+) with a token that is not the registry's$`, w.readWithWrongToken)
	sc.When(`^the runner reads (/\S+) with the admin token$`, w.readWithAdminToken)
	sc.When(`^it registers a managed agent with that key under a random name$`, w.register)
	sc.When(`^it sends the same registration again( with another display name)?$`, w.registerSameAgain)
	sc.When(`^it registers with the payload "([^"]+)"$`, w.registerPayload)
	sc.When(`^it registers the gi its record names as the fqdn$`, w.registerEntity)
	sc.When(`^it registers that agent's domain again with a fresh key(, waiting for the name to free)?$`, w.registerAgain)
	sc.When(`^it registers a managed agent with that key named as that zone$`, w.registerApex)
	sc.When(`^it reads the status of that agent$`, w.readOwnStatus)
	sc.When(`^it reads the status of that agent until its chain head is the (ISSUANCE|KEY_ROTATION|REVOCATION|RETIREMENT)$`, w.readStatusUntilHead)
	sc.When(`^it reads the status of "([^"]+)"$`, w.readStatus)
	sc.When(`^it fetches the operational key document its status names$`, w.fetchOperationalKey)
	sc.When(`^it fetches the operational key document its status names on the host "([^"]+)"$`, w.fetchOperationalKeyOn)
	sc.When(`^it fetches the entity key document its status names$`, w.fetchEntityKey)
	sc.When(`^it fetches the status document its status names$`, w.fetchStatusDocument)
	sc.When(`^it fetches the status document for "([^"]+)" at the place its status names$`, w.fetchStatusDocumentFor)
	sc.When(`^the runner fetches the (ku|ek|su) document the record names$`, w.fetchFromRecord)
	sc.When(`^the runner fetches the policy document and the checkpoint the record's lr names$`, w.fetchTLogPolicyAndCheckpoint)
	sc.When(`^the runner reads the log's tiles and entry bundles the record's lr names$`, w.readTLogTiles)
	sc.When(`^it fetches "([^"]+)" under the log its status names$`, w.fetchTLogPath)
	sc.When(`^it posts to "([^"]+)" under the log its status names$`, w.postTLogPath)
	sc.When(`^the runner reads the log the record's lr names$`, w.readTLogHistory)
	sc.When(`^it reads its prepared ISSUANCE entry$`, w.readPrepared)
	sc.When(`^it countersigns the entry and submits it$`, w.countersignAndSubmit)
	sc.When(`^it countersigns the entry with its timestamp changed and submits it$`, w.countersignTamperedAndSubmit)
	sc.When(`^it countersigns the previous registration's entry and submits it$`, w.countersignPreviousAndSubmit)
	sc.When(`^it submits the same entry again$`, w.submitAgain)
	sc.When(`^it submits an entry it prepared itself$`, w.submitSelfPrepared)
	sc.When(`^it submits a body that is not a log entry$`, w.submitNotAnEntry)
	sc.When(`^it reads the agent list from that agent's name$`, w.readListFromAgent)
	sc.When(`^it reads the agent list with limit (\d+)$`, w.readListWithLimit)
	sc.When(`^it reads the agent list with "([^"]+)"$`, w.readListWithQuery)
	sc.When(`^it reads the next page of the agent list(?: with "([^"]+)")?$`, w.readNextListPage)
	sc.When(`^it revokes that agent with the reason "([^"]+)"$`, w.revoke)
	sc.When(`^it revokes that agent's stream with the reason "([^"]+)"$`, w.revokeOwnStream)
	sc.When(`^it revokes that agent with the reason "([^"]+)" and a member the contract does not define$`, w.revokeUnknownMember)
	sc.When(`^it revokes the previous registration's stream with the reason "([^"]+)"$`, w.revokePreviousStream)
	sc.When(`^it cancels the previous registration's stream$`, w.cancelPreviousStream)
	sc.When(`^it retires the previous registration's stream$`, w.retirePreviousStream)
	sc.When(`^it cancels that agent$`, w.cancel)
	sc.When(`^it retires that agent$`, w.retire)
	sc.When(`^the runner reads the stream its status names$`, w.readStream)
	sc.When(`^it prepares a rotation to the new key$`, w.prepareRotation)
	sc.When(`^it prepares a rotation to the new key naming the new key as the previous one$`, w.prepareRotationNamingNew)
	sc.When(`^it prepares a rotation to the new key with a member the contract does not define$`, w.prepareRotationUnknownMember)
	sc.When(`^it prepares a rotation to the key it holds now$`, w.prepareRotationToCurrent)
	sc.When(`^it prepares a rotation to the key "([^"]+)"$`, w.prepareRotationToFixture)
	sc.When(`^it prepares a rotation to the new key for "([^"]+)"$`, w.prepareRotationFor)
	sc.When(`^it signs the prepared rotation with both keys and submits it$`, w.signRotationAndSubmit)
	sc.When(`^it signs the prepared rotation with both keys and submits it for "([^"]+)"$`, w.signRotationAndSubmitFor)
	sc.When(`^it signs the prepared rotation with the key it holds now alone and submits it$`, w.signRotationPreviousAlone)
	sc.When(`^it signs the prepared rotation with a third key in place of the key it holds now and submits it$`, w.signRotationThirdPrevious)
	sc.When(`^it signs the prepared rotation with both keys, timestamped before its ISSUANCE, and submits it$`, w.signRotationBeforeIssuance)
	sc.When(`^it signs the prepared rotation with both keys, timestamped an hour from now, and submits it$`, w.signRotationInFuture)
	sc.When(`^it signs the prepared rotation with both keys, adds a space after its first brace, and submits it$`, w.signRotationSpaced)
	sc.When(`^it signs the second prepared rotation with both keys and submits it$`, w.signSecondRotationAndSubmit)
	sc.When(`^it rotates the agent's key with dnsid-go$`, w.rotateWithSDK)
	sc.When(`^it resumes the rotation with dnsid-go$`, w.resumeWithSDK)
	sc.When(`^it rotates the agent's key to a fresh (ES256|EdDSA) key through the events route$`, w.rotateThroughEvents)

	sc.Then(`^the registry answers (\d+)$`, w.answers)
	sc.Then(`^the registry answers (\d+) with:$`, w.answersWith)
	sc.Then(`^the answer lists the metric (\S+)$`, w.listsMetric)
	sc.Then(`^the registry answers (\d+) with a JWKS holding exactly the key it registered$`, w.answersJWKS)
	sc.Then(`^the registry answers (\d+) with a JWKS holding one entity key$`, w.answersEntityJWKS)
	sc.Then(`^the registry answers (\d+) with a status document in state (\S+)$`, w.answersStatusDocument)
	sc.Then(`^the registry answers (\d+) with a status document in any state$`, w.answersAnyStatusDocument)
	sc.Then(`^the registry answers (\d+) with a JWKS holding one operational key$`, w.answersOperationalJWKS)
	sc.Then(`^the record validates for the agent and its signature verifies against the key the ek document serves$`, w.recordVerifies)
	sc.Then(`^the registry refuses with (\d+)(?: "([^"]+)")?$`, w.refuses)
	sc.Then(`^the registry refuses with (\d+) "([^"]+)" and a message naming "([^"]+)" or "([^"]+)"$`, w.refusesNaming)
	sc.Then(`^the checkpoint verifies under the policy$`, w.checkpointVerifies)
	sc.Then(`^they reproduce the checkpoint's root$`, w.tilesReproduceRoot)
	sc.Then(`^the answer allows GET alone$`, w.allowsGETAlone)
	sc.Then(`^the answer asks for a Bearer credential$`, w.asksForBearer)
	sc.Then(`^it holds an ISSUANCE entry for the agent whose keys are the ones the record's ku and ek documents serve, with an inclusion proof the policy accepts$`, w.holdsIssuanceEntry)
	sc.Then(`^the registry answers (\d+) with the same prepared entry$`, w.answersSamePreparedEntry)
	sc.Then(`^the registry answers (\d+) with the same registration$`, w.answersSameRegistration)
	sc.Then(`^the registry answers (\d+) with the entry queued$`, w.answersQueued)
	sc.Then(`^the registry answers (\d+) with the same result as before$`, w.answersSameResult)
	sc.Then(`^the stream its status names holds exactly one ISSUANCE entry for that agent$`, w.streamHoldsOneIssuance)
	sc.Then(`^its chain head is the last entry the stream holds for it$`, w.headIsLastEntry)
	sc.Then(`^it lists the (ISSUANCE|KEY_ROTATION) it submitted as pending, or as its chain head$`, w.listsSubmitted)
	sc.Then(`^its chain head names the hash of the entry it submitted$`, w.headNamesHash)
	sc.Then(`^that agent is listed with state (\S+)$`, w.listedWith)
	sc.Then(`^the page is ordered by (created_at|last_transition_at|fqdn) (asc|desc)$`, w.pageOrdered)
	sc.Then(`^the registry answers (\d+) with (\d+) agents? and a next_token$`, w.answersPage)
	sc.Then(`^the registry answers (\d+) with agents other than the previous page's$`, w.answersOtherAgents)
	sc.Then(`^the registry answers (\d+) with the same lifecycle answer as before$`, w.answersSameLifecycle)
	sc.Then(`^it names a stream other than the previous registration's$`, w.namesAnotherStream)
	sc.Then(`^the registry answers (\d+) with a tombstone naming the reason (\S+)$`, w.answersTombstone)
	sc.Then(`^the registry answers (\d+) with a status document in state REVOKED for the reason (\S+)$`, w.answersRevokedStatusDocument)
	sc.Then(`^the answer may be cached for (\d+) seconds$`, w.cacheableFor)
	sc.Then(`^no cache may reuse the answer without asking the registry$`, w.revalidatedOnUse)
	sc.Then(`^it holds a REVOCATION entry for the agent after its ISSUANCE, with an inclusion proof the policy accepts and the reason (\S+)$`, w.holdsRevocationEntry)
	sc.Then(`^the stream its status names holds no entry for that agent$`, w.streamHoldsNoEntry)
	sc.Then(`^the stream its status names holds exactly one REVOCATION entry for that agent$`, w.streamHoldsOneRevocation)
	sc.Then(`^it holds a RETIREMENT entry for the agent after its ISSUANCE, with an inclusion proof the policy accepts$`, w.holdsRetirementEntry)
	sc.Then(`^the stream its status names holds exactly one RETIREMENT entry for that agent$`, w.streamHoldsOneRetirement)
	sc.Then(`^the registry answers (\d+) with the KEY_ROTATION entry chained to its ISSUANCE$`, w.answersRotation)
	sc.Then(`^its chain head names the event ID of the rotation it submitted$`, w.headNamesRotation)
	sc.Then(`^the stream holds its ISSUANCE, then the rotation it submitted$`, w.streamHoldsRotation)
	sc.Then(`^the registry answers (\d+) with a JWKS holding exactly the new key$`, w.answersNewKeyJWKS)
	sc.Then(`^dnsid-go holds the rotation as submitting, with the key it held still active$`, w.holdsRotationSubmitting)
	sc.Then(`^dnsid-go holds the rotation as accepted at the chain head, naming the new key, with the new key active$`, w.holdsRotationAccepted)
	sc.Then(`^a payload the agent signs with its active key verifies against that key$`, w.signedPayloadVerifies)
	sc.Then(`^dnsid-go verifies the agent with the (ES256|EdDSA) key it holds$`, w.sdkVerifiesHeldKey)
	sc.Then(`^dnsid-go verifies the agent's history as its ISSUANCE, then a KEY_ROTATION to the key the operational key document serves$`, w.historyEndsInRotation)
}

// RegisterAgent registers a managed agent with a fresh operational key
// through the reference API, activates it through its ISSUANCE entry and
// returns the name the registry gave it, so the spec suite can run
// against a registry that has no agent to name yet and sees one whose
// identity is issued. It is the runner's setup, not a scenario: the spec
// features know nothing of the API, and a registry that fails here fails
// every spec scenario at its Background.
func RegisterAgent(ctx context.Context, t *Target) (string, error) {
	ctx = WithTarget(ctx, t)
	w := &world{agent: newAgent()}
	if err := w.registered(ctx); err != nil {
		return "", err
	}
	if err := w.activated(ctx); err != nil {
		return "", fmt.Errorf("activating %s: %w", w.agent.fqdn, err)
	}
	return w.agent.fqdn, nil
}
