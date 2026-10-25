Feature: ku-operational-key
  The _dnsid record names the agent's operational key document in ku. A
  relying party fetches it to learn the key the agent signs with, so the
  document is a JWKS with exactly one current signing key, carrying kid
  and alg as the draft requires. The runner does not know which key the
  agent registered, so it checks the document's shape and nothing about
  the key's value.

  Background:
    Given the runner holds the agent's _dnsid record

  @ku-operational-key
  Scenario: the operational key document holds exactly one signing key
    When the runner fetches the ku document the record names
    Then the registry answers 200 with a JWKS holding one operational key
