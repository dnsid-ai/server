Feature: key-algorithms
  The draft lets each operational key declare its own algorithm in its
  JWK's alg, and a relying party verifies whatever the ku document
  serves. An agent may register with an ES256 (P-256) key, as one whose
  key lives in a cloud KMS does, and rotate to an Ed25519 key and back.
  Each rotation is signed by the key it replaces and the key it
  introduces, whatever their algorithms, and after each one dnsid-go
  verifies the agent: the record, the operational key document holding
  exactly the key the agent holds, and the history in the log that
  connects that key to the ISSUANCE.

  Background:
    Given the runner has a DNS resolver

  @key-algorithms
  Scenario: an ES256 agent rotates to Ed25519 and back, and dnsid-go verifies each key
    Given the runner holds a fresh ES256 operational key
    And it has registered a managed agent with that key
    And it has activated that agent through its ISSUANCE entry
    Then dnsid-go verifies the agent with the ES256 key it holds
    When it rotates the agent's key to a fresh EdDSA key through the events route
    Then dnsid-go verifies the agent with the EdDSA key it holds
    When it rotates the agent's key to a fresh ES256 key through the events route
    Then dnsid-go verifies the agent with the ES256 key it holds
