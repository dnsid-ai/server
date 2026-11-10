Feature: server-health
  Every DNSid Server answers three routes beside its API: one that says
  whether it is healthy and one that says which build it is, which need
  no authentication, and one that serves its metrics in Prometheus's text
  format, which needs whatever credential the API needs. When the runner
  cannot reach the target at all, the failure says target_unreachable,
  here as in every scenario.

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

  @metrics
  Scenario: the server serves its metrics
    When the runner reads /health
    And the runner reads /metrics
    Then the registry answers 200
    And the answer lists the metric http_requests_total
