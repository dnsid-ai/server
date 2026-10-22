Feature: server-health
  Every DNSid Server answers two routes without authentication: one that
  says whether it is healthy and one that says which build it is. A
  target that cannot be reached at all is reported as unreachable rather
  than wrong, here as in every scenario.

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
