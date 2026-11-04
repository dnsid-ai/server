Feature: agent-revoke
  A registry revokes an agent when its owner stops it or its key is
  compromised, and cancels a registration whose identity was never
  issued. Either way the agent's records leave DNS at once, its status
  document says REVOKED with the specification's reason code, and its
  operational key document answers 410 with a tombstone, so a relying
  party stops trusting the agent on its next read. The reason a client
  gives is the reference contract's: owner_request maps to the
  specification's cessationOfOperation and key_compromise to
  keyCompromise.

  An agent whose ISSUANCE entry is in the transparency log gets a
  REVOCATION entry in its stream after it, signed by the entity key and
  chained to the ISSUANCE, so the log says the identity ended. The entry
  follows the state: the agent is REVOKED before the entry is appended.
  An agent with nothing submitted has no stream to end, so its revoke
  appends nothing and its status reads CANCELLED; a cancel is that
  revoke. Once the ISSUANCE is submitted it counts as written, so the
  agent is revoked or retired instead of cancelled.

  A stream holds one REVOCATION, so revoking again with the same reason,
  or cancelling again, answers the same and changes nothing, and another
  reason is refused with 409 wrong_state. The routes are this server's
  reference contract, so the statuses and codes are its choices.

  Background:
    Given the runner holds a fresh operational key
    And it has registered a managed agent with that key

  @revoke
  Scenario: an active agent is revoked
    Given it has activated that agent through its ISSUANCE entry
    When it revokes that agent with the reason "owner_request"
    Then the registry answers 200 with:
      | id          | <as registered> |
      | status      | REVOKED         |
      | status_note | <absent>        |

  @wait-revoked
  Scenario: the status of a revoked agent says so
    Given it has activated that agent through its ISSUANCE entry
    And it has revoked that agent with the reason "owner_request"
    When it reads the status of that agent
    Then the registry answers 200 with:
      | status                          | REVOKED              |
      | protocolStatus.state            | REVOKED              |
      | protocolStatus.revocationReason | cessationOfOperation |
      | dns_published                   | false                |
      | revoked_at                      | <non-empty>          |

  @revoke-log
  Scenario: the REVOCATION entry follows the ISSUANCE in the agent's stream
    Given it has activated that agent through its ISSUANCE entry
    And it has revoked that agent with the reason "key_compromise"
    When the runner reads the stream its status names
    Then it holds a REVOCATION entry for the agent after its ISSUANCE, with an inclusion proof the policy accepts and the reason keyCompromise
    When it reads the status of that agent until its chain head is the REVOCATION
    Then the registry answers 200 with:
      | chain_record_status | revoked |
    And its chain head is the last entry the stream holds for it

  @revoke-before-issuance
  Scenario: an agent revoked before its ISSUANCE is cancelled
    When it revokes that agent with the reason "owner_request"
    Then the registry answers 200 with:
      | id     | <as registered> |
      | status | CANCELLED       |
    When it reads the status of that agent
    Then the registry answers 200 with:
      | status                          | CANCELLED            |
      | protocolStatus.state            | REVOKED              |
      | protocolStatus.revocationReason | cessationOfOperation |
      | chain_head                      | <absent>             |
      | chain_record_status             | cancelled            |
    And the stream its status names holds no entry for that agent

  @jwks-tombstone
  Scenario: a revoked agent's operational key document is a tombstone
    Given it has activated that agent through its ISSUANCE entry
    And it has revoked that agent with the reason "key_compromise"
    When it fetches the operational key document its status names
    Then the registry answers 410 with a tombstone naming the reason keyCompromise

  @revoke-replay
  Scenario: revoking again with the same reason answers the same
    Given it has activated that agent through its ISSUANCE entry
    And it has revoked that agent with the reason "owner_request"
    When it revokes that agent with the reason "owner_request"
    Then the registry answers 200 with the same lifecycle answer as before
    And the stream its status names holds exactly one REVOCATION entry for that agent

  @revoke-other-reason
  Scenario: revoking again with another reason is refused
    Given it has activated that agent through its ISSUANCE entry
    And it has revoked that agent with the reason "owner_request"
    When it revokes that agent with the reason "key_compromise"
    Then the registry refuses with 409 "wrong_state"

  @revoke-wrong-id
  Scenario: a revoke naming another agent is refused
    When it revokes that agent with the reason "owner_request" and the agent_id "other.invalid"
    Then the registry refuses with 409 "wrong_agent"

  @revoke-bad-reason
  Scenario: a reason the contract does not define is refused
    When it revokes that agent with the reason "bored"
    Then the registry refuses with 400

  @cancel
  Scenario: a registration in progress is cancelled
    When it cancels that agent
    Then the registry answers 200 with:
      | id     | <as registered> |
      | status | CANCELLED       |
    When it reads the status of that agent
    Then the registry answers 200 with:
      | status                          | CANCELLED            |
      | protocolStatus.state            | REVOKED              |
      | protocolStatus.revocationReason | cessationOfOperation |

  @cancel-replay
  Scenario: cancelling again answers the same
    Given it has cancelled that agent
    When it cancels that agent
    Then the registry answers 200 with the same lifecycle answer as before

  @cancel-active
  Scenario: an agent whose identity was issued cannot be cancelled
    Given it has activated that agent through its ISSUANCE entry
    When it cancels that agent
    Then the registry refuses with 409 "wrong_state"
    When it reads the status of that agent
    Then the registry answers 200 with:
      | status | READY |

  @cancel-after-submit
  Scenario: a registration whose ISSUANCE is submitted cannot be cancelled
    Given it holds the ISSUANCE entry its registration carried
    When it countersigns the entry and submits it
    And it cancels that agent
    Then the registry refuses with 409 "wrong_state" and a message naming "issuance in progress" or "the identity is issued"
    When it reads the status of that agent until its chain head is the ISSUANCE
    Then the registry answers 200 with:
      | status | READY |
