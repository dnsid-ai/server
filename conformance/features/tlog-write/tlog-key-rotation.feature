Feature: tlog-key-rotation
  An ACTIVE agent replaces its operational key by submitting the
  KEY_ROTATION entry the registry prepared, signed with the key it holds
  now (prev_op) and the new key (new_op), at the same events route as its
  ISSUANCE. The registry checks the entry, journals it and answers 202
  queued; it appends the entry on its own. Once the entry is in the
  log the new key is the one key the operational key document serves,
  the status names the KEY_ROTATION as the chain head and the agent stays
  ACTIVE. Until then the old key stays current, since a relying party
  accepts a new key only once its KEY_ROTATION is in the log. The client
  polls the status until its chain head is the entry; sending the same
  bytes again is harmless and never required.

  The route is this server's reference contract, so the statuses and
  codes are its choices: 422 signature_invalid for a missing or wrong
  signature, 422 invalid_entry for an entry that is not well formed for
  the agent's stream, its timestamps included, 409 wrong_state for an
  agent that is not ACTIVE, an entry prepared from a chain that has
  moved on or one the stream has moved past, and 404 not_found for a
  name it does not hold. The codes are the server's default profile; a
  server configured with another error_codes profile fails the scenarios
  whose codes it respells, on purpose.

  Background:
    Given the runner holds a fresh operational key
    And it has registered a managed agent with that key
    And the runner holds a second fresh operational key as the new key

  @rotation-submit
  Scenario: the rotation takes effect once it is in the log
    Given it has activated that agent through its ISSUANCE entry
    And it has prepared a rotation to the new key
    When it signs the prepared rotation with both keys and submits it
    Then the registry answers 202 with the entry queued
    When it reads the status of that agent
    Then it lists the KEY_ROTATION it submitted as pending, or as its chain head
    When it reads the status of that agent until its chain head is the KEY_ROTATION
    Then the registry answers 200 with:
      | state           | ACTIVE    |
      | dns             | published |
      | pending_entries | <empty>   |
      | chain_head.seq  | 1         |
    And its chain head names the hash of the entry it submitted
    And its chain head names the event ID of the rotation it submitted
    And its chain head is the last entry the stream holds for it
    And the stream holds its ISSUANCE, then the rotation it submitted
    When it fetches the operational key document its status names
    Then the registry answers 200 with a JWKS holding exactly the new key

  @rotation-submit-again
  Scenario: the same rotation submitted again answers where it is
    Given it has activated that agent through its ISSUANCE entry
    And it has prepared a rotation to the new key
    When it signs the prepared rotation with both keys and submits it
    Then the registry answers 202 with the entry queued
    When it reads the status of that agent until its chain head is the KEY_ROTATION
    Then its chain head is the last entry the stream holds for it
    When it submits the same entry again
    Then the registry answers 200 with the same result as before

  @rotation-submit-refused
  Scenario: a rotation signed with the previous key alone is refused
    Given it has activated that agent through its ISSUANCE entry
    And it has prepared a rotation to the new key
    When it signs the prepared rotation with the key it holds now alone and submits it
    Then the registry refuses with 422 "signature_invalid"

  @rotation-submit-refused
  Scenario: a rotation whose previous-key signature is another key's is refused
    Given it has activated that agent through its ISSUANCE entry
    And it has prepared a rotation to the new key
    When it signs the prepared rotation with a third key in place of the key it holds now and submits it
    Then the registry refuses with 422 "signature_invalid"

  @rotation-submit-refused
  Scenario: a rotation timestamped before the ISSUANCE is refused
    Given it has activated that agent through its ISSUANCE entry
    And it has prepared a rotation to the new key
    When it signs the prepared rotation with both keys, timestamped before its ISSUANCE, and submits it
    Then the registry refuses with 422 "invalid_entry"

  @rotation-submit-refused
  Scenario: a rotation timestamped in the future is refused
    Given it has activated that agent through its ISSUANCE entry
    And it has prepared a rotation to the new key
    When it signs the prepared rotation with both keys, timestamped an hour from now, and submits it
    Then the registry refuses with 422 "invalid_entry"

  @rotation-submit-refused
  Scenario: a rotation not in canonical form is refused
    Given it has activated that agent through its ISSUANCE entry
    And it has prepared a rotation to the new key
    When it signs the prepared rotation with both keys, adds a space after its first brace, and submits it
    Then the registry refuses with 422 "invalid_entry"

  @rotation-submit-refused
  Scenario: a rotation for an agent revoked since it was prepared is refused
    Given it has activated that agent through its ISSUANCE entry
    And it has prepared a rotation to the new key
    And it has revoked that agent with the reason "cessationOfOperation"
    When it signs the prepared rotation with both keys and submits it
    Then the registry refuses with 409 "wrong_state"

  @rotation-submit-refused
  Scenario: a rotation prepared before another rotation took effect is refused
    Given it has activated that agent through its ISSUANCE entry
    And it has prepared a rotation to the new key
    And it has prepared a second rotation to a third key
    When it signs the prepared rotation with both keys and submits it
    Then the registry answers 202 with the entry queued
    When it reads the status of that agent until its chain head is the KEY_ROTATION
    And it signs the second prepared rotation with both keys and submits it
    Then the registry refuses with 409 "wrong_state"

  @rotation-submit-refused
  Scenario: a rotation submitted again after the agent was revoked is refused
    Given it has activated that agent through its ISSUANCE entry
    And it has prepared a rotation to the new key
    When it signs the prepared rotation with both keys and submits it
    Then the registry answers 202 with the entry queued
    When it reads the status of that agent until its chain head is the KEY_ROTATION
    And it revokes that agent with the reason "cessationOfOperation"
    And it reads the status of that agent until its chain head is the REVOCATION
    And it submits the same entry again
    Then the registry refuses with 409 "wrong_state"

  @rotation-submit-refused
  Scenario: an unknown name is refused
    Given it has activated that agent through its ISSUANCE entry
    And it has prepared a rotation to the new key
    When it signs the prepared rotation with both keys and submits it for "unknown-agent.invalid"
    Then the registry refuses with 404 "not_found"
