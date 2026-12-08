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

package main

import (
	"context"
	"fmt"
	"log"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/config"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

func main() {
	ctx := context.Background()
	const fqdn = "my-agent.agents.test"

	// The registry's /v2 API.
	registry, err := dnsid.NewRegistryClientWithOptions("http://localhost:8080",
		dnsid.WithRegistryAPI(dnsid.RegistryAPIV2),
		dnsid.WithAuthToken(""), // your API token; the anonymous authenticator needs none
	)
	if err != nil {
		log.Fatal(err)
	}

	// The agent's Ed25519 key, created on the first run and kept in my-agent.jwk.
	keys, err := dnsid.LoadOrCreateLocalKeyProvider("my-agent.jwk", dnsid.JoseAlgEdDSA)
	if err != nil {
		log.Fatal(err)
	}

	// 1. Create the identity.
	// Register the agent's name and public key; the agent starts PROVISIONING.
	created, err := registry.CreateAgent(ctx, &dnsid.CreateAgentRequest{Domain: fqdn, PublicKey: keys.JWK()})
	if err != nil {
		log.Fatal(err)
	}

	// The registry prepares the ISSUANCE log entry, signed with its entity key.
	prepared, err := registry.PrepareIssuance(ctx, fqdn, "")
	if err != nil {
		log.Fatal(err)
	}

	// Countersign the entry with the agent's key: open the agent's stream in the
	// log, parse the entry, add the agent's signature and serialize it again.
	tlog, err := c2sptlog.New(created.PublicationConfig.LogRef)
	if err != nil {
		log.Fatal(err)
	}
	event, err := tlog.ParsePreparedEvent(prepared.EntryBytes)
	if err != nil {
		log.Fatal(err)
	}
	event, err = tlog.SignPreparedEvent(ctx, event, c2sptlog.SignerOperationalCountersignature, keys)
	if err != nil {
		log.Fatal(err)
	}
	entry, err := tlog.PreparedEntryBytes(ctx, event)
	if err != nil {
		log.Fatal(err)
	}

	// Submit the countersigned entry. The registry publishes the agent's _dnsid
	// record, appends the entry to the log, and the agent becomes ACTIVE.
	_, err = registry.SubmitPreparedEvent(ctx, fqdn, entry, "", nil)
	if err != nil {
		log.Fatal(err)
	}
	_, err = registry.WaitForStatus(ctx, fqdn, []string{"ACTIVE"}, nil)
	if err != nil {
		log.Fatal(err)
	}

	// 2. Verify: resolve _dnsid and check the record, its keys, its status and the log.
	// The resolver picks up the new zone file within a few seconds, so retry until it does.
	verifier, err := config.IdentityManagerFromEnvironment(ctx, nil, dnsid.Config{}, config.Dependencies{})
	if err != nil {
		log.Fatal(err)
	}
	verified, err := verifier.VerifyDomain(ctx, fqdn)
	for i := 0; err != nil && i < 10; i++ {
		time.Sleep(time.Second)
		verified, err = verifier.RefreshDomain(ctx, fqdn, dnsid.VerifyDomainOpts{})
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("verified:", verified.Status().State)

	// 3. Revoke.
	_, err = registry.RevokeAgent(ctx, fqdn, &dnsid.RevokeAgentRequest{AgentID: created.ID, Reason: dnsid.RegistryRevocationReasonOwnerRequest})
	if err != nil {
		log.Fatal(err)
	}

	// 4. Verify again, bypassing the cache: the agent is revoked, so this fails.
	_, err = verifier.RefreshDomain(ctx, fqdn, dnsid.VerifyDomainOpts{})
	fmt.Println("refused:", err)
}
