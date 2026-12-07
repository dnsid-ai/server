Feature: agent-retirement
  A registry retires an agent its owner has stopped using: the identity
  ends in good standing, which is not a revocation. Its records leave
  DNS, so nothing new is verified against it, but its operational key
  document keeps serving the key it registered until the name is
  registered again, so a signature it made while it was active can still
  be checked; the key stays in its stream's ISSUANCE entry in the log for
  good. Its status document says RETIRED with no reason.

  Retirement ends the agent's stream in the transparency log with a
  RETIREMENT entry after its ISSUANCE, signed by the entity key and
  chained to the ISSUANCE. The entry follows the state: the agent is
  RETIRED before the entry is appended. Only an ACTIVE agent retires,
  so an agent whose identity was never issued is refused, and a retired
  agent is never revoked or cancelled afterwards.

  The status route's dns reads withdrawn once the RETIREMENT is the
  chain head and nothing is pending.

  A stream holds one RETIREMENT, so retiring again answers the same and
  changes nothing. The route is this server's reference contract, so
  the statuses and codes are its choices: 409 wrong_state for an agent
  that cannot retire, and 409 stream_moved for a retire naming a stream
  that is no longer the name's current one.

  Background:
    Given the runner holds a fresh operational key
    And it has registered a managed agent with that key

  @retire
  Scenario: an active agent is retired
    Given it has activated that agent through its ISSUANCE entry
    When it retires that agent
    Then the registry answers 200 with:
      | fqdn        | <as registered> |
      | stream_id   | <as registered> |
      | state       | RETIRED         |
      | status      | <absent>        |
      | status_note | <absent>        |
    When it reads the status of that agent until its chain head is the RETIREMENT
    Then the registry answers 200 with:
      | state             | RETIRED   |
      | revocation_reason | <absent>  |
      | dns               | withdrawn |
      | pending_entries   | <empty>   |

  @retire-idempotent
  Scenario: retiring again answers the same
    Given it has activated that agent through its ISSUANCE entry
    And it has retired that agent
    When it retires that agent
    Then the registry answers 200 with the same lifecycle answer as before
    And the stream its status names holds exactly one RETIREMENT entry for that agent

  @jwks-serves-retired
  Scenario: a retired agent's operational key is still served
    Given it has activated that agent through its ISSUANCE entry
    And it has retired that agent
    When it fetches the operational key document its status names
    Then the registry answers 200 with a JWKS holding exactly the key it registered

  @status-service-retired
  Scenario: a retired agent's status document says so
    Given it has activated that agent through its ISSUANCE entry
    And it has retired that agent
    When it fetches the status document its status names
    Then the registry answers 200 with a status document in state RETIRED
    And the answer may be cached for 300 seconds

  @retirement-entry
  Scenario: the RETIREMENT entry follows the ISSUANCE in the agent's stream
    Given it has activated that agent through its ISSUANCE entry
    And it has retired that agent
    When the runner reads the stream its status names
    Then it holds a RETIREMENT entry for the agent after its ISSUANCE, with an inclusion proof the policy accepts
    When it reads the status of that agent until its chain head is the RETIREMENT
    Then the registry answers 200 with:
      | chain_head.type | RETIREMENT |
      | chain_head.seq  | 1          |
      | dns             | withdrawn  |
      | pending_entries | <empty>    |
    And its chain head is the last entry the stream holds for it

  @revoke-after-retire
  Scenario: a retired agent cannot be revoked
    Given it has activated that agent through its ISSUANCE entry
    And it has retired that agent
    When it revokes that agent with the reason "keyCompromise"
    Then the registry refuses with 409 "wrong_state"

  @cancel-after-retire
  Scenario: a retired agent cannot be cancelled
    Given it has activated that agent through its ISSUANCE entry
    And it has retired that agent
    When it cancels that agent
    Then the registry refuses with 409 "wrong_state"

  @retire-provisioning
  Scenario: an agent whose identity was never issued cannot retire
    When it retires that agent
    Then the registry refuses with 409 "wrong_state"

  @reregister-retired @retire-stream-moved
  Scenario: a retired name registers again once its RETIREMENT is in the log
    Given it has activated that agent through its ISSUANCE entry
    And it has retired that agent
    When it reads the status of that agent until its chain head is the RETIREMENT
    And it registers that agent's domain again with a fresh key, waiting for the name to free
    Then the registry answers 201 with:
      | fqdn  | <as registered> |
      | state | PROVISIONING    |
    And it names a stream other than the previous registration's
    Given it has activated that agent through its ISSUANCE entry
    When it fetches the operational key document its status names
    Then the registry answers 200 with a JWKS holding exactly the key it registered
    When it retires the previous registration's stream
    Then the registry refuses with 409 "stream_moved"
    When it reads the status of that agent
    Then the registry answers 200 with:
      | stream_id | <as registered> |
      | state     | ACTIVE          |
