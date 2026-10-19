# Gherkin form of conformance/scenarios/agent_register.go, written for
# ADR 0004 so the two can be compared line by line. Each "# <name>"
# comment is the Go step of that name; the Gherkin lines under it are
# what that step does. The scenario ID and the step names are the ones
# the Go version uses. This file is a document, not a test fixture.

@core @required
Feature: agent-register
  Register a managed agent the way dnsid-go does and read it back. The
  registry assigns a name under its zone and answers 201 with the id, the
  domain and the VERIFICATION status; the status route then shows the
  agent in PROVISIONING with a challenge to answer, and 404 for an agent
  it does not hold.

  Scenario: agent-register
    # register
    Given the runner holds a fresh operational key
    When it registers a managed agent with that key and no domain
    Then the registry answers 201
    And the body carries a non-empty "id"
    And the body carries a "domain" that is its own normalised form
    And the body carries "status" "VERIFICATION"
    And the body carries a non-empty "status_url"
    # status-provisioning
    When it reads the status of the agent it registered
    Then the registry answers 200
    And the body carries the registered "id" and "domain"
    And the body carries "status" "VERIFICATION"
    And the body carries "protocolStatus.state" "PROVISIONING"
    And the body carries a non-empty "challenge"
    And the body carries a non-empty "challenge_expires_at"
    # status-unknown
    When it reads the status of "no-such-agent.invalid"
    Then the registry refuses with 404 "not_found"
