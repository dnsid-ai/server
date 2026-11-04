Feature: agent-register
  A registry creates a managed agent from an operational key alone and
  names it under its zone. The registration answers the agent's ISSUANCE
  entry, and the agent stays provisioning until the entry, countersigned,
  makes it active. The status route shows which.
  The entity the status names as the governance_id answers for every
  agent and serves the entity key document on its own host, so its name
  is never an agent's. A zone's own name is an agent's when the registry
  holds the zone and can give it an address record; the runner cannot
  name such a zone on its own, so the apex scenario runs only when
  --apex-zone names one and is skipped otherwise. A zone has one apex
  name, so the scenario registers it once, submits its ISSUANCE, which is
  when the registry publishes its records, and then reads the documents
  under it; a second run against the same registry finds the name taken.

  A registration the registry cannot use is refused, and nothing is
  stored. The payloads are files under conformance/testdata/requests,
  posted as they are. The registration route is this server's reference
  contract, so the statuses are its choices: 400 for a body it cannot
  use, 403 for a self-managed agent, which it does not register. The
  error code and message are not checked, since a second implementation
  might word them differently.

  Background:
    Given the runner holds a fresh operational key

  @register
  Scenario: registering with a key and no domain creates a managed agent
    When it registers a managed agent with that key and no domain
    Then the registry answers 201 with:
      | id             | <non-empty>  |
      | domain         | <normalised> |
      | status         | VERIFICATION |
      | status_url     | <non-empty>  |
      | issuance_entry | <non-empty>  |

  @status-provisioning
  Scenario: a registered agent is provisioning
    Given it has registered a managed agent with that key
    When it reads the status of that agent
    Then the registry answers 200 with:
      | id                   | <as registered> |
      | domain               | <as registered> |
      | status               | VERIFICATION    |
      | protocolStatus.state | PROVISIONING    |

  @status-unknown
  Scenario: an agent the registry does not hold has no status
    When it reads the status of "no-such-agent.invalid"
    Then the registry refuses with 404 "not_found"

  @register-entity
  Scenario: the entity's name is not an agent
    Given it has registered a managed agent with that key
    When it registers the governance_id its status names as the domain
    Then the registry refuses with 400

  @apex
  Scenario: a zone's own name registers at its apex, with its records published and its key document on it
    Given the runner was told a zone the registry holds
    When it registers a managed agent with that key named as that zone
    Then the registry answers 201 with:
      | id         | <non-empty>  |
      | domain     | <that zone>  |
      | status     | VERIFICATION |
      | status_url | <non-empty>  |
    When it reads the status of that agent
    Then the registry answers 200 with:
      | domain        | <that zone> |
      | dns_published | false       |
    Given it holds the ISSUANCE entry its registration carried
    When it countersigns the entry and submits it
    Then the registry answers 202 with the entry submitting
    When it reads the status of that agent until chain_record_status is accepted
    Then the registry answers 200 with:
      | domain        | <that zone> |
      | dns_published | true        |
    When it fetches the operational key document its status names
    Then the registry answers 200 with a JWKS holding exactly the key it registered

  @register-malformed
  Scenario Outline: a malformed registration is refused: <case>
    When it registers with the payload "<payload>"
    Then the registry refuses with <status>

    Examples:
      | case                               | payload                             | status |
      | a private key                      | register-private-key.json           | 400    |
      | a key on the wrong curve           | register-x25519.json                | 400    |
      | a key of the wrong type            | register-p256.json                  | 400    |
      | a non-canonical point              | register-noncanonical.json          | 400    |
      | the identity point                 | register-identity.json              | 400    |
      | an x that is not base64url         | register-bad-base64.json            | 400    |
      | a key without x                    | register-no-x.json                  | 400    |
      | a key for encryption               | register-use-enc.json               | 400    |
      | no key                             | register-no-key.json                | 400    |
      | a self-managed agent               | register-self-managed.json          | 403    |
      | a domain outside the zone          | register-outside-zone.json          | 400    |
      | a domain that is not a name        | register-invalid-domain.json        | 400    |
      | a capabilities URL with a fragment | register-capabilities-fragment.json | 400    |
      | a capabilities URL over http       | register-capabilities-http.json     | 400    |
      | an empty body                      | register-empty.txt                  | 400    |
      | a body that is not JSON            | register-not-json.txt               | 400    |
