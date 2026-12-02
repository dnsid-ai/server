Feature: agent-list
  A registry lists the agents it holds a page at a time, which is how an
  operator or the CLI's agent list reads them. A page carries an agents
  list and, unless it is the last, a next_cursor that leads to the next
  page; the cursor is opaque to the client. Each entry is the agent in
  the shape the status route answers: fqdn, fqdn_display, stream_id,
  state, cancelled, last_transition_at, created_at and record. A registry that has run this suite before
  holds many agents, so the runner walks the pages until it finds the
  one it registered, and gives up after two hundred pages.

  The list route is this server's reference contract, so the statuses
  are its choices: 400 for a limit or cursor it cannot use. The error
  code is not checked, since a second implementation might word it
  differently.

  Background:
    Given the runner holds a fresh operational key

  @list-agents
  Scenario: a registered agent is on a page of the list
    Given it has registered a managed agent with that key
    When it reads the agent list a page at a time until it finds that agent
    Then that agent is listed with state PROVISIONING

  @list-agents-page
  Scenario: a page holds as many agents as asked and its cursor leads to the next
    Given it has registered a managed agent with that key
    And it has registered a second managed agent with a fresh key
    When it reads the agent list with limit 1
    Then the registry answers 200 with 1 agent and a next_cursor
    When it reads the next page of the agent list
    Then the registry answers 200 with agents other than the previous page's

  @list-agents-bad-cursor
  Scenario: a cursor the registry did not issue is refused
    When it reads the agent list with the cursor "not-a-cursor"
    Then the registry refuses with 400

  @list-agents-bad-limit
  Scenario: a limit of zero is refused
    When it reads the agent list with limit 0
    Then the registry refuses with 400
