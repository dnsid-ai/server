Feature: agent-register
  A registry creates a managed agent from an operational key alone and
  names it under its zone. The agent stays provisioning until the ISSUANCE
  entry it countersigns makes it active; the status route shows which.

  Background:
    Given the runner holds a fresh operational key

  @register
  Scenario: registering with a key and no domain creates a managed agent
    When it registers a managed agent with that key and no domain
    Then the registry answers 201 with:
      | id         | <non-empty>  |
      | domain     | <normalised> |
      | status     | VERIFICATION |
      | status_url | <non-empty>  |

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
