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

  The record route answers the record's canonical content, the bytes the
  entity key signs, and the kid of the key that signs them; the tags it
  carries are the ones the status published.

  A managed agent's records are published once its ISSUANCE entry is
  submitted, so its status reports dns_published false until then.
  Beside the TXT record a registry may publish the agent's address
  record, an A, AAAA or CNAME at the agent's own name pointing at the
  operator's ingress, so the name resolves with no step by the operator;
  a registry that serves its zones some other way publishes the TXT
  record alone. Nothing else is published under the name.

  Background:
    Given the runner holds a fresh operational key

  @entity-key
  Scenario: the entity key is served on the entity's host
    Given it has registered a managed agent with that key
    When it fetches the entity key document its status names
    Then the registry answers 200 with a JWKS holding one entity key

  @canonical-record
  Scenario: the canonical record carries the published values
    Given it has registered a managed agent with that key
    And it has learned the entity key its status names
    When it asks for the canonical record naming that entity key
    Then the registry answers 200 with the canonical record of that agent
