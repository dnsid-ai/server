Feature: tlog-key-rotation-prepare
  An ACTIVE agent replaces its operational key through a KEY_ROTATION
  entry in its stream. The agent asks the registry to prepare the entry,
  naming the key it holds now and sending the new one in a JSON body;
  the registry answers the entry's bytes, the next entry of the agent's
  stream, chained to the last entry submitted for it. The entry names
  the current key by its RFC 7638 thumbprint, carries the new key whole
  with its thumbprint, and holds no signature: the log method has the
  agent sign it with both keys, the old one and the new one, and gives
  the entity no role in it. Preparing is a POST only to carry the key in
  a body, and writes nothing: the agent's status, its operational key
  document and its stream are as they were, and the registry stores no
  copy of the entry. The tlog-key-rotation feature submits the signed
  entry.

  The route is this server's reference contract, so the statuses and
  codes are its choices: 200 with the entry as the body, never cached;
  409 wrong_state for an agent that is not ACTIVE or a previous key that
  is not the current one; 400 invalid_public_key for a new key the
  registry would not register, the current key again included; 400 for
  a body with a member the contract does not define; 404
  not_found for a name it does not hold. The codes are the server's
  default profile; a server configured with another error_codes profile
  fails the scenarios whose codes it respells, on purpose.

  Background:
    Given the runner holds a fresh operational key
    And it has registered a managed agent with that key
    And the runner holds a second fresh operational key as the new key

  @rotation-prepare
  Scenario: the registry prepares the rotation of an active agent
    Given it has activated that agent through its ISSUANCE entry
    When it prepares a rotation to the new key
    Then the registry answers 200 with the KEY_ROTATION entry chained to its ISSUANCE

  @rotation-prepare-changes-nothing
  Scenario: preparing a rotation changes nothing
    Given it has activated that agent through its ISSUANCE entry
    And it has prepared a rotation to the new key
    When it reads the status of that agent
    Then the registry answers 200 with:
      | state           | ACTIVE   |
      | chain_head.type | ISSUANCE |
      | pending_entries | <empty>  |
    When it fetches the operational key document its status names
    Then the registry answers 200 with a JWKS holding exactly the key it registered
    And the stream its status names holds exactly one ISSUANCE entry for that agent

  @rotation-prepare-refused
  Scenario: an agent that is not active is refused
    When it prepares a rotation to the new key
    Then the registry refuses with 409 "wrong_state"

  @rotation-prepare-refused
  Scenario: a revoked agent is refused
    Given it has activated that agent through its ISSUANCE entry
    And it has revoked that agent with the reason "cessationOfOperation"
    When it prepares a rotation to the new key
    Then the registry refuses with 409 "wrong_state"

  @rotation-prepare-refused
  Scenario: a previous key that is not the current one is refused
    Given it has activated that agent through its ISSUANCE entry
    When it prepares a rotation to the new key naming the new key as the previous one
    Then the registry refuses with 409 "wrong_state"

  @rotation-prepare-refused
  Scenario: the current key as the new key is refused
    Given it has activated that agent through its ISSUANCE entry
    When it prepares a rotation to the key it holds now
    Then the registry refuses with 400 "invalid_public_key"

  @rotation-prepare-refused
  Scenario Outline: a new key the registry would not register is refused
    Given it has activated that agent through its ISSUANCE entry
    When it prepares a rotation to the key "<key>"
    Then the registry refuses with 400 "invalid_public_key"

    Examples:
      | key          |
      | x25519.json  |
      | p256.json    |

  @rotation-prepare-refused
  Scenario: a body with a member the contract does not define is refused
    Given it has activated that agent through its ISSUANCE entry
    When it prepares a rotation to the new key with a member the contract does not define
    Then the registry refuses with 400

  @rotation-prepare-refused
  Scenario: an unknown name is refused
    When it prepares a rotation to the new key for "unknown-agent.invalid"
    Then the registry refuses with 404 "not_found"
