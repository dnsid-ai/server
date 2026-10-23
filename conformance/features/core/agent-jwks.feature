Feature: agent-jwks
  A registry serves each managed agent's documents on the agent's own
  name. A relying party fetches the operational key from the host the
  _dnsid record names, and the agent's operator hosts nothing. The
  agent's status reports the operational key URL. The document there is
  a JWKS with exactly one current key, carrying kid and alg as the draft
  requires. A name under the registry's zone that no agent holds has no
  documents.

  Background:
    Given the runner holds a fresh operational key

  @jwks
  Scenario: the operational key is served on the agent's name
    Given it has registered a managed agent with that key
    When it fetches the operational key document its status names
    Then the registry answers 200 with a JWKS holding exactly the key it registered

  @jwks-kid
  Scenario: a key registered without a kid is served with one
    Given it strips the kid from that key
    And it has registered a managed agent with that key
    When it fetches the operational key document its status names
    Then the registry answers 200 with a JWKS holding exactly the key it registered

  @host-unknown
  Scenario: a name under the zone that no agent holds has no documents
    Given it has registered a managed agent with that key
    When it fetches /.well-known/jwks.json on a name under the zone that no agent holds
    Then the registry refuses with 404 "not_found"
