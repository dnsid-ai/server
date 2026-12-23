Feature: agent-jwks
  A registry serves each managed agent's documents on the agent's own
  name. A relying party fetches the operational key from the host the
  _dnsid record names, and the agent's operator hosts nothing. The
  agent's status reports the operational key URL. The document there is
  a JWKS with exactly one current key, carrying kid and alg as the draft
  requires. No cache may reuse an ACTIVE agent's document without asking
  the registry, so a revoke is seen at once.

  A DNS name is the same in any case and with or without its trailing
  dot, and a Host header can carry a port, so the document is served
  under those spellings of the name too. An IP literal and the zone
  itself name no agent. What a registry answers there is its own choice,
  since the draft says nothing about hosts that are no agent's; this
  server answers 404. In the outline, {name} is the host the status
  names for the document, {NAME} the same in upper case and {zone} the
  zone it is under.

  Background:
    Given the runner holds a fresh operational key

  @jwks
  Scenario: the operational key is served on the agent's name
    Given it has registered a managed agent with that key
    When it fetches the operational key document its status names
    Then the registry answers 200 with a JWKS holding exactly the key it registered

  @jwks-kid
  Scenario: a key registered without a kid is served with one
    Given it strips the kid from that key
    And it has registered a managed agent with that key
    When it fetches the operational key document its status names
    Then the registry answers 200 with a JWKS holding exactly the key it registered

  @jwks-host
  Scenario Outline: the document is on the agent's name and nowhere else: <case>
    Given it has registered a managed agent with that key
    When it fetches the operational key document its status names on the host "<host>"
    Then the registry answers <status>

    Examples:
      | case                | host       | status |
      | with a port         | {name}:443 | 200    |
      | in upper case       | {NAME}     | 200    |
      | with a trailing dot | {name}.    | 200    |
      | an IP literal       | 127.0.0.1  | 404    |
      | the zone apex       | {zone}     | 404    |

  @jwks-active
  Scenario: an active agent's key document is fetched fresh, so a revoke is seen at once
    Given it has registered a managed agent with that key
    And it has activated that agent through its ISSUANCE entry
    When it fetches the operational key document its status names
    Then the registry answers 200 with a JWKS holding exactly the key it registered
    And no cache may reuse the answer without asking the registry
