Feature: tlog-issuance
  A registry activates a managed agent through the agent's ISSUANCE
  entry in the transparency log (ADR 0001). The registry prepares the
  entry: the lifecycle event for the agent's stream, naming the entity,
  the entity key and the agent's operational key, signed by the entity
  key. The agent adds its operational countersignature and submits the
  bytes unchanged. The runner plays the agent the way dnsid-go's client
  does: it asks for the entry and parses it. Preparing moves nothing; the
  agent stays in PROVISIONING until the countersigned entry is accepted.

  The prepare route takes an Idempotency-Key the agent chooses for the
  one signing transaction, and asking again with the same key answers
  the same bytes. The route is this server's reference contract, so the
  statuses are its choices: 201 for a fresh answer and 200 for a replay.

  Background:
    Given the runner holds a fresh operational key
    And it has registered a managed agent with that key

  @tlog-issuance-prepare
  Scenario: the registry prepares the agent's ISSUANCE entry for it to countersign
    When it asks the registry to prepare its ISSUANCE entry
    Then the registry answers 201 with a prepared entry bound to the record's log reference
    When it reads the status of that agent
    Then the registry answers 200 with:
      | status               | VERIFICATION |
      | protocolStatus.state | PROVISIONING |

  @tlog-issuance-prepare-replay
  Scenario: asking again under the same key answers the same entry
    Given it has asked the registry to prepare its ISSUANCE entry
    When it asks the registry to prepare its ISSUANCE entry again
    Then the registry answers 200 with the same prepared entry
