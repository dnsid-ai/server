Feature: auth-token
  A deployment of this server closes its reference API to anyone without
  a credential. The token authenticator holds two tokens, an admin token
  and a user token, and a request that carries either one as
  Authorization: Bearer reaches the API; any other request gets 401
  unauthorized and a WWW-Authenticate header asking for a Bearer
  credential. The runner sends --token on every request to --base-url, so
  every other suite runs as the user token too. Without --token every
  scenario here is skipped, since the target may accept anyone.

  Background:
    Given the runner was told the registry's token

  @token-required
  Scenario: a request with no credential is refused
    When the runner reads /api/v1/agent with no credential
    Then the registry refuses with 401 "unauthorized"
    And the answer asks for a Bearer credential

  @token-wrong
  Scenario: a token that is not the registry's is refused
    When the runner reads /api/v1/agent with a token that is not the registry's
    Then the registry refuses with 401 "unauthorized"

  @token-metrics
  Scenario: the metrics route needs a credential too
    When the runner reads /metrics with no credential
    Then the registry refuses with 401 "unauthorized"

  @token-user
  Scenario: the user token reaches the API
    When the runner reads /api/v1/agent
    Then the registry answers 200

  @token-admin
  Scenario: the admin token reaches the API
    Given the runner was told the registry's admin token
    When the runner reads /api/v1/agent with the admin token
    Then the registry answers 200
