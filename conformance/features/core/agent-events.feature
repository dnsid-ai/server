Feature: agent-events
  A registry keeps a list of what happened to each agent, so an operator
  can read its history from the API: oldest first, a page at a time, the
  page size set by the limit and the next page reached by the cursor the
  previous one answered. Registration is the first event; every later
  transition appends one. The runner reads the list the way dnsid-go's
  registry client does and checks each event the way it reads one: it
  names the agent, says what kind of event it is and when it happened,
  and the list is in the order it happened. Another registry may record
  more than one event at registration, so the runner looks for a CREATED
  event rather than for exactly one.

  The events route is this server's reference contract, so the
  refusals are its choices: 404 for an agent the registry does not hold
  and 400 for a page it cannot serve, such as a limit of zero.

  Background:
    Given the runner holds a fresh operational key
    And it has registered a managed agent with that key

  @agent-events
  Scenario: a registered agent has a CREATED event
    When it reads the events of that agent
    Then the registry answers 200 with an event list holding a CREATED event for that agent

  @agent-events-limit
  Scenario: the limit sets the page size
    When it reads the events of that agent with limit 1
    Then the registry answers 200 with an event list of exactly 1 event

  @agent-events-unknown
  Scenario: an agent the registry does not hold has no events
    When it reads the events of "no-such-agent.invalid"
    Then the registry refuses with 404 "not_found"

  @agent-events-bad-limit
  Scenario: a limit of zero is refused
    When it reads the events of that agent with limit 0
    Then the registry refuses with 400
