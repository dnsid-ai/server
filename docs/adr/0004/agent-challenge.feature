# Gherkin form of conformance/scenarios/agent_challenge.go, written for
# ADR 0004 so the two can be compared line by line. Each "# <name>"
# comment is the Go step of that name; the Gherkin lines under it are
# what that step does. The scenario ID and the step names are the ones
# the Go version uses. This file is a document, not a test fixture.

@core @required
Feature: agent-challenge
  Prove possession of the operational key the way dnsid-go does: register,
  read the nonce from the status route, sign it, send it, and see the agent
  become READY. Before the right answer come the answers a registry must
  refuse without moving the agent: a nonce it did not issue, no nonce, and
  a signature by another key. After it come a replay of the accepted
  answer, accepted again since the route is idempotent, another answer,
  refused because the agent is no longer in VERIFICATION, and an answer
  for an agent that does not exist.

  Scenario: agent-challenge
    # register
    Given the runner holds a fresh operational key
    And it has registered a managed agent with that key and read its challenge
    # answer-wrong-nonce
    When it answers with a nonce the registry did not issue, signed by its key
    Then the registry refuses with 400 "challenge_not_found"
    # answer-without-nonce
    When it answers with a signature and no nonce
    Then the registry refuses with 400
    # answer-wrong-key
    When it answers with the issued nonce signed by another key
    Then the registry refuses with 400 "signature_verification_failed"
    # still-provisioning
    When it reads the status of the agent it registered
    Then the registry answers 200
    And the body carries "status" "VERIFICATION"
    And the body carries "protocolStatus.state" "PROVISIONING"
    And the body carries the challenge that was issued
    # answer
    When it answers with the issued nonce signed by its key
    Then the registry answers 202
    # status-active
    When it reads the status of the agent it registered
    Then the registry answers 200
    And the body carries the registered "id"
    And the body carries "status" "READY"
    And the body carries "protocolStatus.state" "ACTIVE"
    And the body carries no "challenge"
    And the body carries no "challenge_expires_at"
    # replay
    When it sends the accepted answer again
    Then the registry answers 202
    # answer-after-active
    When it answers with a nonce the registry did not issue, signed by its key
    Then the registry refuses with 409 "agent_not_in_verification"
    # challenge-unknown
    When it answers the challenge of "no-such-agent.invalid", signed by its key
    Then the registry refuses with 404 "not_found"
