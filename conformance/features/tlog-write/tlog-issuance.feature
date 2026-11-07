Feature: tlog-issuance
  A registry activates a managed agent through the agent's ISSUANCE
  entry in the transparency log (ADR 0001). The registry prepares the
  entry when the agent registers and answers it with the registration:
  the lifecycle event for the agent's stream, naming the entity, the
  entity key and the agent's operational key, timestamped at the
  registration and signed by the entity key. The agent adds its
  operational countersignature and submits the bytes unchanged. That
  countersignature proves the agent holds the key it registered, so an
  accepted entry is what moves it from PROVISIONING to ACTIVE; nothing
  else does. The runner plays the agent: take the entry, parse,
  countersign, submit.

  The registry checks a submitted entry itself, not against a stored
  copy: it must be an entry of the agent's stream, its fields must be
  this agent's (its domain, the entity as gi, the entity key and the
  registered operational key), its timestamp no later than the
  registry's clock, and both signatures must verify. The prepare route
  rebuilds the entry the registration carried, so until the ISSUANCE is
  in the log a GET answers the same bytes however often and changes
  nothing the submit checks. Once it is, the route refuses with 409
  wrong_state, because a later rotation would change the key the rebuilt
  entry names. Submitting the same entry again answers the same result,
  and the log takes the entry once. The submit does not wait for the log: the registry answers
  202 with the entry submitting, its hash and no index, and appends the
  entry on its own. The agent polls its status until its chain head is
  the ISSUANCE and chain_record_status is active: the head carries the
  entry's index and final event reference, so the agent never needs to
  send the bytes again. Sending them again answers 200 with the same
  index and reference. The routes are this server's reference contract,
  so the statuses and codes are its choices: 202 submitting and 200
  accepted; 422 signature_invalid for an entry whose signatures do not
  verify, such as one whose timestamp changed after the entity signed
  it, or one the agent built itself, which lacks the entity's signature;
  422 preparation_mismatch for an entry whose fields name another agent
  or key; 422 invalid_entry for a body that is not a log entry of the
  agent's stream at all. The codes are the server's default profile; a
  server configured with another error_codes profile fails the scenarios
  whose codes it respells, on purpose.

  Background:
    Given the runner holds a fresh operational key
    And it has registered a managed agent with that key

  @tlog-issuance
  Scenario: the agent countersigns its ISSUANCE entry and becomes active
    Given it holds the ISSUANCE entry its registration carried
    When it countersigns the entry and submits it
    Then the registry answers 202 with the entry submitting
    When it reads the status of that agent until its chain head is the ISSUANCE
    Then the registry answers 200 with:
      | status               | READY    |
      | protocolStatus.state | ACTIVE   |
      | dns_published        | true     |
      | chain_record_status  | active   |
    And its chain head is the last entry the stream holds for it

  @tlog-issuance-acknowledged
  Scenario: the submit is acknowledged before its index, which the status reports later
    Given it holds the ISSUANCE entry its registration carried
    When it countersigns the entry and submits it
    Then the registry answers 202 with the entry submitting
    When it reads the status of that agent until its chain head is the ISSUANCE
    Then its chain head is the last entry the stream holds for it
    When it submits the same entry again
    Then the registry answers 200 with the same result as before
    And the stream its status names holds exactly one ISSUANCE entry for that agent

  @tlog-issuance-prepare
  Scenario: the prepare route answers the entry the registration carried, and reading it changes nothing
    Given it holds the ISSUANCE entry its registration carried
    When it reads its prepared ISSUANCE entry
    Then the registry answers 200 with the same prepared entry
    When it reads its prepared ISSUANCE entry
    Then the registry answers 200 with the same prepared entry
    When it countersigns the entry and submits it
    Then the registry answers 202 with the entry submitting

  @tlog-issuance-prepare-logged
  Scenario: the prepare route refuses once the ISSUANCE is in the log
    Given it has activated that agent through its ISSUANCE entry
    When it reads its prepared ISSUANCE entry
    Then the registry refuses with 409 "wrong_state"

  @tlog-issuance-replay
  Scenario: submitting the accepted entry again answers the same result
    Given it has activated that agent through its ISSUANCE entry
    When it submits the same entry again
    Then the registry answers 200 with the same result as before
    And the stream its status names holds exactly one ISSUANCE entry for that agent

  @tlog-issuance-tampered
  Scenario: an entry whose timestamp changed without the entity's signature is refused
    Given it holds the ISSUANCE entry its registration carried
    When it countersigns the entry with its timestamp changed and submits it
    Then the registry refuses with 422 "signature_invalid"

  @tlog-issuance-not-an-entry
  Scenario: a body that is not a log entry is refused
    Given it holds the ISSUANCE entry its registration carried
    When it submits a body that is not a log entry
    Then the registry refuses with 422 "invalid_entry"

  @tlog-issuance-not-prepared
  Scenario: an entry the registry did not sign is refused
    When it submits an entry it prepared itself
    Then the registry refuses with 422 "signature_invalid"
