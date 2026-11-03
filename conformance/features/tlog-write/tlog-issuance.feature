Feature: tlog-issuance
  A registry activates a managed agent through the agent's ISSUANCE
  entry in the transparency log (ADR 0001). The registry prepares the
  entry: the lifecycle event for the agent's stream, naming the entity,
  the entity key and the agent's operational key, signed by the entity
  key. The agent adds its operational countersignature and submits the
  bytes unchanged. That countersignature proves the agent holds the key
  it registered, so an accepted entry is what moves it from
  PROVISIONING to ACTIVE; nothing else does. The runner plays the agent
  the way dnsid-go's client does: prepare, parse, countersign, submit.

  The registry keeps one preparation per agent, so asking again answers
  the same bytes; submitting the same entry again answers the same
  result, and the log takes the entry once. The submit does not wait for
  the log: the registry answers 202 with the entry submitting, its hash
  and no index, and appends the entry on its own. The agent polls its
  status until chain_record_status is accepted, then sends the same bytes
  again for the 200 that carries the index and the final event
  reference. The routes are this server's reference contract, so the
  statuses and codes are its choices: 202 submitting and 200 accepted;
  404 preparation_not_found for an
  entry with no preparation to check it against; 422
  preparation_mismatch for bytes that differ from what was prepared,
  which a client that re-serialised the entry or signed something else
  would send; 422 invalid_entry for a body that is not a log entry at
  all. The codes are the server's default profile; a server configured
  with another error_codes profile fails the scenarios whose codes it
  respells, on purpose.

  Background:
    Given the runner holds a fresh operational key
    And it has registered a managed agent with that key

  @tlog-issuance
  Scenario: the agent countersigns its ISSUANCE entry and becomes active
    When it asks the registry to prepare its ISSUANCE entry
    Then the registry answers 201 with a prepared entry bound to the record's log reference
    When it countersigns the entry and submits it
    Then the registry answers 202 with the entry submitting
    When it reads the status of that agent until chain_record_status is accepted
    Then the registry answers 200 with:
      | status               | READY    |
      | protocolStatus.state | ACTIVE   |
      | dns_published        | true     |
      | chain_record_status  | accepted |

  @tlog-issuance-acknowledged
  Scenario: the submit is acknowledged before its index, which the same bytes answer later
    Given it has asked the registry to prepare its ISSUANCE entry
    When it countersigns the entry and submits it
    Then the registry answers 202 with the entry submitting
    When it reads the status of that agent until chain_record_status is accepted
    And it submits the same entry again
    Then the registry answers 200 with the entry accepted
    And the stream its status names holds exactly one ISSUANCE entry for that agent

  @tlog-issuance-prepare-replay
  Scenario: asking again answers the same entry
    Given it has asked the registry to prepare its ISSUANCE entry
    When it asks the registry to prepare its ISSUANCE entry again
    Then the registry answers 200 with the same prepared entry

  @tlog-issuance-replay
  Scenario: submitting the accepted entry again answers the same result
    Given it has activated that agent through its ISSUANCE entry
    When it submits the same entry again
    Then the registry answers 200 with the same result as before
    And the stream its status names holds exactly one ISSUANCE entry for that agent

  @tlog-issuance-tampered
  Scenario: an entry that differs from its preparation is refused
    Given it has asked the registry to prepare its ISSUANCE entry
    When it countersigns the entry with its timestamp changed and submits it
    Then the registry refuses with 422 "preparation_mismatch"

  @tlog-issuance-not-an-entry
  Scenario: a body that is not a log entry is refused
    Given it has asked the registry to prepare its ISSUANCE entry
    When it submits a body that is not a log entry
    Then the registry refuses with 422 "invalid_entry"

  @tlog-issuance-not-prepared
  Scenario: an entry the registry did not prepare is refused
    When it submits an entry it prepared itself
    Then the registry refuses with 404 "preparation_not_found"
