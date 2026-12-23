Feature: status-service
  A registry serves a status document for each agent, which the _dnsid
  record's su tag names. A relying party reads it on every verification
  to learn whether the agent is valid right now, so it needs no
  credential. The document carries the agent's spec state, when it last
  changed, and the reason code once the agent is REVOKED, and nothing
  else. The runner checks it the way dnsid-go does when it verifies an
  agent. The agent's status reports the URL. No cache may reuse an ACTIVE
  agent's document without asking the registry, so a revoke is seen at
  once; a REVOKED agent's never changes, so it may be cached.

  A name no agent holds has no document; this server answers 404 in its
  error shape.

  Background:
    Given the runner holds a fresh operational key

  @status-service
  Scenario: a provisioning agent's status document says so
    Given it has registered a managed agent with that key
    When it fetches the status document its status names
    Then the registry answers 200 with a status document in state PROVISIONING

  @status-service-unknown
  Scenario: an agent the registry does not hold has no status document
    Given it has registered a managed agent with that key
    When it fetches the status document for "no-such-agent.invalid" at the place its status names
    Then the registry refuses with 404 "not_found"

  @status-service-active
  Scenario: an active agent's status document says so
    Given it has registered a managed agent with that key
    And it has activated that agent through its ISSUANCE entry
    When it fetches the status document its status names
    Then the registry answers 200 with a status document in state ACTIVE
    And no cache may reuse the answer without asking the registry

  @status-service-revoked
  Scenario: a revoked agent's status document carries the reason
    Given it has registered a managed agent with that key
    And it has activated that agent through its ISSUANCE entry
    And it has revoked that agent with the reason "keyCompromise"
    When it fetches the status document its status names
    Then the registry answers 200 with a status document in state REVOKED for the reason keyCompromise
    And the answer may be cached for 300 seconds
