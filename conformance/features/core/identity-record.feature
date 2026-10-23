Feature: identity-record
  A registry publishes a signed _dnsid record for each managed agent. The
  record names the accountable entity in gi and the entity key, which
  signs the record, by URL in ek; a relying party fetches that document
  and verifies the signature against it. The entity key is one for the
  whole registry, so it answers for every agent whatever zone the agent
  is under, and it is not the agent's operational key: the draft keeps
  the two apart.

  The agent's status reports the entity under publication_config.governance_id
  and the entity key URL under publication_config.ek_url. The document
  there is a JWKS with exactly one current key, carrying kid and alg as
  the draft requires, on the entity's own host or a name under it.

  Background:
    Given the runner holds a fresh operational key

  @entity-key
  Scenario: the entity key is served on the entity's host
    Given it has registered a managed agent with that key
    When it fetches the entity key document its status names
    Then the registry answers 200 with a JWKS holding one entity key
