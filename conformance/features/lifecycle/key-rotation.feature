Feature: key-rotation
  An agent's operator replaces its operational key without registering
  again, with the client dnsid-go ships: it prepares the KEY_ROTATION,
  signs it with the key it holds and the new one, submits it, and makes
  the new key its own only once the registry has accepted the entry into
  the log and fresh DNS, document and log evidence verifies its publication.
  The client learns the key it signs as the previous one from
  the agent's verified history in the log, and it resumes after the
  status shows the rotation as the chain head by sending the same bytes,
  which the registry answers with the entry's place in the log.

  Afterwards a relying party sees what it saw before, with the new key:
  the operational key document holds exactly one key, the status
  document says ACTIVE, and the agent's history in the log connects the
  new key to its ISSUANCE through the KEY_ROTATION, which is what the
  draft requires before it accepts the key.

  Background:
    Given the runner has a DNS resolver
    And the runner holds a fresh operational key
    And it has registered a managed agent with that key
    And it has activated that agent through its ISSUANCE entry

  @key-rotation
  Scenario: the agent rotates its key with dnsid-go and verifies with the new key
    When it rotates the agent's key with dnsid-go
    Then dnsid-go holds the rotation as submitting, with the key it held still active
    When it reads the status of that agent until its chain head is the KEY_ROTATION
    And it resumes the rotation with dnsid-go
    Then dnsid-go holds the rotation as accepted at the chain head, naming the new key, with the new key active
    When it fetches the operational key document its status names
    Then the registry answers 200 with a JWKS holding exactly the new key
    And a payload the agent signs with its active key verifies against that key
    When it fetches the status document its status names
    Then the registry answers 200 with a status document in state ACTIVE
    When the runner reads the stream its status names
    Then dnsid-go verifies the agent's history as its ISSUANCE, then a KEY_ROTATION to the key the operational key document serves
