# Gherkin form of the agent-register scenario, written for ADR 0004. One
# scenario per behaviour, each independent, with the Background run before
# it; the tag on a scenario is its stable name for reports and --skip.
# This file is a document beside the ADR, not a test fixture.

@core @required
Feature: agent-register
  A registry creates a managed agent from an operational key alone, names
  it, and holds a challenge for it until the key's owner answers.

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
  Scenario: a registered agent is provisioning until its challenge is answered
    Given it has registered a managed agent with that key
    When it reads the status of that agent
    Then the registry answers 200 with:
      | id                   | <as registered> |
      | domain               | <as registered> |
      | status               | VERIFICATION    |
      | protocolStatus.state | PROVISIONING    |
      | challenge            | <non-empty>     |
      | challenge_expires_at | <non-empty>     |

  @status-unknown
  Scenario: an agent the registry does not hold has no status
    When it reads the status of "no-such-agent.invalid"
    Then the registry refuses with 404 "not_found"
