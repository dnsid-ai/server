# Gherkin form of the agent-challenge scenario, written for ADR 0004. One
# scenario per behaviour, each independent, with the Background run before
# it; the tag on a scenario is its stable name for reports and --skip.
# This file is a document beside the ADR, not a test fixture.

@core @required
Feature: agent-challenge
  An agent proves it holds the operational key by signing the nonce the
  status route handed out. Until the right answer arrives every wrong
  answer is refused and the agent stays provisioning. After it the agent
  is active, the accepted answer may be sent again, and nothing else is.

  Background:
    Given the runner holds a fresh operational key
    And it has registered a managed agent with that key and read its challenge

  @answer-wrong-nonce
  Scenario: a nonce the registry did not issue is refused
    When it answers with a nonce the registry did not issue, signed by its key
    Then the registry refuses with 400 "challenge_not_found"

  @answer-without-nonce
  Scenario: an answer without a nonce is refused
    When it answers with a signature and no nonce
    Then the registry refuses with 400

  @answer-wrong-key
  Scenario: a signature by another key is refused
    When it answers with the issued nonce signed by another key
    Then the registry refuses with 400 "signature_verification_failed"

  @still-provisioning
  Scenario: refused answers leave the agent provisioning with its challenge
    When it answers with a nonce the registry did not issue, signed by its key
    And it answers with a signature and no nonce
    And it answers with the issued nonce signed by another key
    And it reads the status of that agent
    Then the registry answers 200 with:
      | status               | VERIFICATION |
      | protocolStatus.state | PROVISIONING |
      | challenge            | <as issued>  |

  @answer
  Scenario: the right answer activates the agent
    When it answers with the issued nonce signed by its key
    Then the registry answers 202
    And the status of that agent now reads:
      | id                   | <as registered> |
      | status               | READY           |
      | protocolStatus.state | ACTIVE          |
      | challenge            | <absent>        |
      | challenge_expires_at | <absent>        |

  @replay
  Scenario: the accepted answer can be sent again
    Given it has answered its challenge
    When it sends the accepted answer again
    Then the registry answers 202

  @answer-after-active
  Scenario: any other answer after activation is refused
    Given it has answered its challenge
    When it answers with a nonce the registry did not issue, signed by its key
    Then the registry refuses with 409 "agent_not_in_verification"

  @challenge-unknown
  Scenario: an agent the registry does not hold has no challenge to answer
    When it answers the challenge of "no-such-agent.invalid", signed by its key
    Then the registry refuses with 404 "not_found"
