Feature: agent-jwks
  A registry serves each managed agent's documents on the agent's own
  name, so a relying party fetches the operational key from the host the
  _dnsid record names and the agent's operator hosts nothing. A name
  under the registry's zone that no agent holds has no documents.

  Background:
    Given the runner holds a fresh operational key
    And it has registered a managed agent with that key

  @host-unknown
  Scenario: a name under the zone that no agent holds has no documents
    When it fetches /.well-known/jwks.json on a name under the zone that no agent holds
    Then the registry refuses with 404 "not_found"
