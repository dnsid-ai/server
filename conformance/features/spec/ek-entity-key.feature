Feature: ek-entity-key
  The _dnsid record names the entity key document in ek, on the host of
  the accountable entity gi or a name under it. The document is a JWKS
  with exactly one signing key, carrying kid and alg, and that key is not
  the agent's operational key: the draft keeps the key that signs the
  record apart from the key the agent signs with, so the runner fetches
  the ku document first and compares the two by RFC 7638 thumbprint.

  Background:
    Given the runner holds the agent's _dnsid record

  @ek-entity-key
  Scenario: the entity key document holds one key that is not the operational key
    Given the runner has learned the operational key the record names
    When the runner fetches the ek document the record names
    Then the registry answers 200 with a JWKS holding one entity key
