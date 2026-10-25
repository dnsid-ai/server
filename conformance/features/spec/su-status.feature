Feature: su-status
  The _dnsid record names the agent's status document in su. A relying
  party reads it on every verification to learn whether the agent is
  valid right now, so it needs no credential, and it carries the agent's
  spec state, when it last changed, and the reason code once the agent
  is REVOKED, and nothing else. The runner checks the document the way
  dnsid-go does when it verifies an agent. It does not know what the
  operator did with the agent, so the state may be any of the six.

  Background:
    Given the runner holds the agent's _dnsid record

  @su-status
  Scenario: the status document says what state the agent is in
    When the runner fetches the su document the record names
    Then the registry answers 200 with a status document in any state
