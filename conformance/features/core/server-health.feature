Feature: server-health
  Every DNSid Server answers two routes without authentication: one that
  says whether it is healthy and one that says which build it is. When
  the runner cannot reach the target at all, the failure says
  target_unreachable, here as in every scenario.

  @health
  Scenario: the server reports it is healthy
    When the runner reads /health
    Then the registry answers 200 with:
      | status | ok |

  @version
  Scenario: the server reports its version
    When the runner reads /version
    Then the registry answers 200 with:
      | version | <non-empty> |
