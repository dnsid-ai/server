Feature: agent-list
  A registry lists the registrations it holds a page at a time, which is
  how an operator or the CLI's agent list finds agents by name, state,
  zone or time. A row is one registration, in the shape the status
  route answers: fqdn, fqdn_display, zone, stream_id, state, cancelled,
  last_transition_at, created_at and record. With no state named, the
  list holds the agents that have not ended and were not cancelled. A
  page that is not the last carries a next_token, which the next request
  sends back as next with the same query without fqdn. The fqdn parameter
  starts the first page at a name, so fqdn with limit 1 finds an agent
  when the first row is that name.

  The list route is this server's reference contract, so the statuses
  are its choices: 400 for a limit, a token or a combination it cannot
  use. The error code is not checked, since a second implementation
  might word it differently.

  Background:
    Given the runner holds a fresh operational key

  @list-agents
  Scenario: a registered agent is the first row from its name
    Given it has registered a managed agent with that key
    When it reads the agent list from that agent's name
    Then that agent is listed with state PROVISIONING

  @list-agents-page
  Scenario: a page holds as many agents as asked and its token leads to the next
    Given it has registered a managed agent with that key
    And it has registered a second managed agent with a fresh key
    When it reads the agent list with limit 1
    Then the registry answers 200 with 1 agent and a next_token
    When it reads the next page of the agent list
    Then the registry answers 200 with agents other than the previous page's

  @list-agents-sorted
  Scenario: a page is in the order asked
    Given it has registered a managed agent with that key
    And it has registered a second managed agent with a fresh key
    When it reads the agent list with "sort=created_at&order=desc"
    Then the page is ordered by created_at desc

  @list-agents-ended
  Scenario: a cancelled agent is listed only when asked for
    Given it has registered a managed agent with that key
    When it cancels that agent
    Then the registry answers 200 with:
      | state     | REVOKED |
      | cancelled | true    |
    When it reads the agent list from that agent's name
    Then that agent is not listed
    When it reads the agent list from that agent's name with "state=REVOKED"
    Then that agent is not listed
    When it reads the agent list from that agent's name with "state=REVOKED&include_cancelled=true"
    Then that agent is listed with state REVOKED and cancelled

  @list-agents-bad-next
  Scenario: a token the registry did not issue is refused
    When it reads the agent list with "next=not-a-token"
    Then the registry refuses with 400

  @list-agents-next-other-query
  Scenario: a token sent with another query is refused
    Given it has registered a managed agent with that key
    And it has registered a second managed agent with a fresh key
    When it reads the agent list with limit 1
    Then the registry answers 200 with 1 agent and a next_token
    When it reads the next page of the agent list with "sort=created_at"
    Then the registry refuses with 400

  @list-agents-fqdn-time-sort
  Scenario: a name to start at is refused under a time sort
    When it reads the agent list with "fqdn=a.example&sort=created_at"
    Then the registry refuses with 400

  @list-agents-from-then-next
  Scenario: a walk from a name follows its token without the name
    Given it has registered a managed agent with that key
    And it has registered a second managed agent with a fresh key
    When it reads the agent list with "fqdn=a&limit=1"
    Then the registry answers 200 with 1 agent and a next_token
    When it reads the next page of the agent list
    Then the registry answers 200 with agents other than the previous page's

  @list-agents-unknown-parameter
  Scenario: a query parameter the route does not take is refused
    When it reads the agent list with "cursor=abc"
    Then the registry refuses with 400

  @list-agents-bad-limit
  Scenario: a limit of zero is refused
    When it reads the agent list with limit 0
    Then the registry refuses with 400
