Feature: agent-register
  A registry creates a managed agent from an operational key alone and
  names it under its zone. The registration answers the agent's ISSUANCE
  entry, and the agent stays provisioning until the entry, countersigned,
  makes it active. The status route shows which, and its dns says where
  the records stand: none before anything is written, pending while an
  entry waits, published once the ISSUANCE is the chain head.
  The entity the record names as gi answers for every
  agent and serves the entity key document on its own host, so its name
  is never an agent's. A zone's own name is an agent's when the registry
  holds the zone and can give it an address record; the runner cannot
  name such a zone on its own, so the apex scenario runs only when
  --apex-zone names one and is skipped otherwise. A zone has one apex
  name, so the scenario registers it once, submits its ISSUANCE, which is
  when the registry publishes its records, and then reads the documents
  under it; a second run against the same registry finds the name taken.

  A name is taken while a registration that can still be used holds it.
  Once its agent is cancelled, revoked or retired, the same name registers
  again as a new agent with its own stream in the log, and the routes and
  documents at the name answer for the new agent. A revoked or retired
  agent's closing entry is written after the state changes, so the name
  frees once it is: the runner retries a registration refused with 409
  while the previous registration's entry is written, for as long as it
  waits for a chain head.

  A registration the registry cannot use is refused, and nothing is
  stored. The payloads are files under conformance/testdata/requests,
  posted as they are. The registration route is this server's reference
  contract, so the statuses are its choices: 400 for a body it cannot
  use, a member the contract does not define included. The error code
  and message are not checked, since a second implementation might word
  them differently.

  Background:
    Given the runner holds a fresh operational key

  @register
  Scenario: registering with a key and no domain creates a managed agent
    When it registers a managed agent with that key and no domain
    Then the registry answers 201 with:
      | fqdn           | <normalised> |
      | stream_id      | <non-empty>  |
      | state          | PROVISIONING |
      | cancelled      | false        |
      | record.v       | <non-empty>  |
      | record.ku      | <non-empty>  |
      | issuance_entry | <non-empty>  |
      | status         | <absent>     |
      | status_url     | <absent>     |

  @status-provisioning
  Scenario: a registered agent is provisioning
    Given it has registered a managed agent with that key
    When it reads the status of that agent
    Then the registry answers 200 with:
      | fqdn      | <as registered> |
      | stream_id       | <as registered> |
      | state           | PROVISIONING    |
      | cancelled       | false           |
      | dns             | none            |
      | pending_entries | <empty>         |
      | chain_head      | <absent>        |

  @status-unknown
  Scenario: an agent the registry does not hold has no status
    When it reads the status of "no-such-agent.invalid"
    Then the registry refuses with 404 "not_found"

  @register-entity
  Scenario: the entity's name is not an agent
    Given it has registered a managed agent with that key
    When it registers the gi its record names as the fqdn
    Then the registry refuses with 400

  @apex
  Scenario: a zone's own name registers at its apex, with its records published and its key document on it
    Given the runner was told a zone the registry holds
    When it registers a managed agent with that key named as that zone
    Then the registry answers 201 with:
      | fqdn      | <that zone>  |
      | stream_id | <non-empty>  |
      | state     | PROVISIONING |
    When it reads the status of that agent
    Then the registry answers 200 with:
      | fqdn | <that zone> |
      | dns  | none        |
    Given it holds the ISSUANCE entry its registration carried
    When it countersigns the entry and submits it
    Then the registry answers 202 with the entry queued
    When it reads the status of that agent until its chain head is the ISSUANCE
    Then the registry answers 200 with:
      | fqdn            | <that zone> |
      | dns             | published   |
      | pending_entries | <empty>     |
    When it fetches the operational key document its status names
    Then the registry answers 200 with a JWKS holding exactly the key it registered

  @register-taken
  Scenario: a name held by a live agent stays taken
    Given it has registered a managed agent with that key
    When it registers that agent's domain again with a fresh key
    Then the registry refuses with 409 "agent_exists"
    Given it has activated that agent through its ISSUANCE entry
    When it registers that agent's domain again with a fresh key
    Then the registry refuses with 409 "agent_exists"

  @reregister-cancelled
  Scenario: a cancelled name registers again
    Given it has registered a managed agent with that key
    And it has cancelled that agent
    When it registers that agent's domain again with a fresh key
    Then the registry answers 201 with:
      | fqdn  | <as registered> |
      | state | PROVISIONING    |
    And it names a stream other than the previous registration's
    When it reads the status of that agent
    Then the registry answers 200 with:
      | state      | PROVISIONING |
      | cancelled  | false        |
      | chain_head | <absent>     |

  @reregister-revoked
  Scenario: a revoked name registers again once its REVOCATION is in the log
    Given it has registered a managed agent with that key
    And it has activated that agent through its ISSUANCE entry
    And it has revoked that agent with the reason "cessationOfOperation"
    When it reads the status of that agent until its chain head is the REVOCATION
    And it registers that agent's domain again with a fresh key, waiting for the name to free
    Then the registry answers 201 with:
      | fqdn  | <as registered> |
      | state | PROVISIONING    |
    And it names a stream other than the previous registration's
    Given it has activated that agent through its ISSUANCE entry
    When it reads the status of that agent
    Then the registry answers 200 with:
      | state           | ACTIVE    |
      | dns             | published |
      | pending_entries | <empty>   |
    When it fetches the operational key document its status names
    Then the registry answers 200 with a JWKS holding exactly the key it registered

  @register-malformed
  Scenario Outline: a malformed registration is refused: <case>
    When it registers with the payload "<payload>"
    Then the registry refuses with <status>

    Examples:
      | case                                  | payload                             | status |
      | a private key                         | register-private-key.json           | 400    |
      | a key on the wrong curve              | register-x25519.json                | 400    |
      | a key of the wrong type               | register-p256.json                  | 400    |
      | a non-canonical point                 | register-noncanonical.json          | 400    |
      | the identity point                    | register-identity.json              | 400    |
      | an x that is not base64url            | register-bad-base64.json            | 400    |
      | a key without x                       | register-no-x.json                  | 400    |
      | a key for encryption                  | register-use-enc.json               | 400    |
      | no key                                | register-no-key.json                | 400    |
      | a domain outside the zone             | register-outside-zone.json          | 400    |
      | a domain that is not a name           | register-invalid-domain.json        | 400    |
      | a capabilities URL with a fragment    | register-capabilities-fragment.json | 400    |
      | a capabilities URL over http          | register-capabilities-http.json     | 400    |
      | an empty body                         | register-empty.txt                  | 400    |
      | a body that is not JSON               | register-not-json.txt               | 400    |
      | a member the contract does not define | register-unknown-member.json        | 400    |
