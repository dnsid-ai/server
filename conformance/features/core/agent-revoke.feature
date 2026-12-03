Feature: agent-revoke
  A registry revokes an agent when its owner stops it or its key is
  compromised. The agent's records leave DNS at once, its status
  document says REVOKED with the specification's reason code, and its
  operational key document answers 410 with a tombstone, so a relying
  party stops trusting the agent on its next read. The reason a client
  gives is the specification's code, which the status document carries
  as given.

  An agent whose ISSUANCE entry is in the transparency log gets a
  REVOCATION entry in its stream after it, signed by the entity key and
  chained to the ISSUANCE, so the log says the identity ended. The entry
  follows the state: the agent is REVOKED before the entry is appended.
  An agent with nothing submitted has no stream to end, so a revoke of
  it is refused and it is cancelled instead: a cancel deletes the
  registration, answers the agent as it was, and leaves nothing behind,
  so the name then has no agent. Once the ISSUANCE is submitted it
  counts as written, so the agent is revoked or retired instead of
  cancelled.

  A name can be registered again once its agent ends, so a revoke or a
  cancel may name the registration it means by its stream_id. One whose
  stream is no longer the name's current one is refused with 409
  wrong_state and leaves the newer registration as it was.

  The status route's dns reads withdrawn once the REVOCATION is the
  chain head and nothing is pending.

  A stream holds one REVOCATION, so revoking again with the same reason
  answers the same and changes nothing, and another reason is refused
  with 409 wrong_state. Cancelling again finds no agent. The routes are this server's
  reference contract, so the statuses and codes are its choices: 400
  for a body it cannot use, a member the contract does not define
  included.

  Background:
    Given the runner holds a fresh operational key
    And it has registered a managed agent with that key

  @revoke
  Scenario: an active agent is revoked
    Given it has activated that agent through its ISSUANCE entry
    When it revokes that agent with the reason "cessationOfOperation"
    Then the registry answers 200 with:
      | fqdn              | <as registered>      |
      | stream_id         | <as registered>      |
      | state             | REVOKED              |
      | revocation_reason | cessationOfOperation |
      | status            | <absent>             |
      | status_note       | <absent>             |

  @wait-revoked
  Scenario: the status of a revoked agent says so
    Given it has activated that agent through its ISSUANCE entry
    And it has revoked that agent with the reason "cessationOfOperation"
    When it reads the status of that agent until its chain head is the REVOCATION
    Then the registry answers 200 with:
      | state              | REVOKED              |
      | revocation_reason  | cessationOfOperation |
      | dns                | withdrawn            |
      | pending_entries    | <empty>              |
      | last_transition_at | <non-empty>          |
      | revoked_at         | <absent>             |

  @revoke-log
  Scenario: the REVOCATION entry follows the ISSUANCE in the agent's stream
    Given it has activated that agent through its ISSUANCE entry
    And it has revoked that agent with the reason "keyCompromise"
    When the runner reads the stream its status names
    Then it holds a REVOCATION entry for the agent after its ISSUANCE, with an inclusion proof the policy accepts and the reason keyCompromise
    When it reads the status of that agent until its chain head is the REVOCATION
    Then the registry answers 200 with:
      | chain_head.type     | REVOCATION |
      | chain_head.seq      | 1          |
      | dns                 | withdrawn  |
      | pending_entries     | <empty>    |
    And its chain head is the last entry the stream holds for it

  @revoke-before-issuance
  Scenario: an agent with nothing submitted cannot be revoked
    When it revokes that agent with the reason "cessationOfOperation"
    Then the registry refuses with 409 "wrong_state"
    When it reads the status of that agent
    Then the registry answers 200 with:
      | state           | PROVISIONING |
      | chain_head      | <absent>     |
      | pending_entries | <empty>      |
      | dns             | none         |
    And the stream its status names holds no entry for that agent

  @jwks-tombstone
  Scenario: a revoked agent's operational key document is a tombstone
    Given it has activated that agent through its ISSUANCE entry
    And it has revoked that agent with the reason "keyCompromise"
    When it fetches the operational key document its status names
    Then the registry answers 410 with a tombstone naming the reason keyCompromise

  @revoke-replay
  Scenario: revoking again with the same reason answers the same
    Given it has activated that agent through its ISSUANCE entry
    And it has revoked that agent with the reason "cessationOfOperation"
    When it revokes that agent with the reason "cessationOfOperation"
    Then the registry answers 200 with the same lifecycle answer as before
    And the stream its status names holds exactly one REVOCATION entry for that agent

  @revoke-other-reason
  Scenario: revoking again with another reason is refused
    Given it has activated that agent through its ISSUANCE entry
    And it has revoked that agent with the reason "cessationOfOperation"
    When it revokes that agent with the reason "keyCompromise"
    Then the registry refuses with 409 "wrong_state"

  @revoke-bad-reason
  Scenario: a reason the contract does not define is refused
    When it revokes that agent with the reason "bored"
    Then the registry refuses with 400

  @revoke-unknown-member
  Scenario: a revoke body with a member the contract does not define is refused
    When it revokes that agent with the reason "cessationOfOperation" and a member the contract does not define
    Then the registry refuses with 400
    When it reads the status of that agent
    Then the registry answers 200 with:
      | state | PROVISIONING |

  @cancel
  Scenario: a registration in progress is cancelled and deleted
    When it cancels that agent
    Then the registry answers 200 with:
      | fqdn       | <as registered> |
      | stream_id  | <as registered> |
      | state      | PROVISIONING    |
      | chain_head | <absent>        |
      | dns        | none            |
    When it reads the status of that agent
    Then the registry refuses with 404 "not_found"

  @cancel-replay
  Scenario: cancelling again finds no agent
    Given it has cancelled that agent
    When it cancels that agent
    Then the registry refuses with 404 "not_found"

  @cancel-active
  Scenario: an agent whose identity was issued cannot be cancelled
    Given it has activated that agent through its ISSUANCE entry
    When it cancels that agent
    Then the registry refuses with 409 "wrong_state"
    When it reads the status of that agent
    Then the registry answers 200 with:
      | state | ACTIVE |

  @cancel-after-submit
  Scenario: a registration whose ISSUANCE is submitted cannot be cancelled
    Given it holds the ISSUANCE entry its registration carried
    When it countersigns the entry and submits it
    And it cancels that agent
    Then the registry refuses with 409 "wrong_state" and a message naming "issuance in progress" or "the identity is issued"
    When it reads the status of that agent until its chain head is the ISSUANCE
    Then the registry answers 200 with:
      | state | ACTIVE |

  @revoke-stream-current
  Scenario: a revoke naming the agent's own stream revokes it
    Given it has activated that agent through its ISSUANCE entry
    When it revokes that agent's stream with the reason "cessationOfOperation"
    Then the registry answers 200 with:
      | stream_id | <as registered> |
      | state     | REVOKED         |

  @revoke-stream-moved
  Scenario: a revoke naming an earlier registration's stream leaves the newer one as it was
    Given it has cancelled that agent
    When it registers that agent's domain again with a fresh key
    Then the registry answers 201 with:
      | state | PROVISIONING |
    When it revokes the previous registration's stream with the reason "keyCompromise"
    Then the registry refuses with 409 "wrong_state"
    When it reads the status of that agent
    Then the registry answers 200 with:
      | stream_id | <as registered> |
      | state     | PROVISIONING    |

  @cancel-stream-moved
  Scenario: a cancel naming an earlier registration's stream leaves the newer one as it was
    Given it has cancelled that agent
    When it registers that agent's domain again with a fresh key
    Then the registry answers 201 with:
      | state | PROVISIONING |
    When it cancels the previous registration's stream
    Then the registry refuses with 409 "wrong_state"
    When it reads the status of that agent
    Then the registry answers 200 with:
      | stream_id | <as registered> |
      | state     | PROVISIONING    |
