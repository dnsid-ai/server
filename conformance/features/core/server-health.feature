Feature: server-health
  Every DNSid Server answers four routes beside its API: one that says
  whether it is healthy, one that says which build it is and one that
  serves the OpenAPI contract it speaks, which need no authentication,
  and one that serves its metrics in Prometheus's text format, which
  needs whatever credential the API needs. When the runner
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

  @contract
  Scenario: the server serves its contract
    When the runner reads /openapi.json
    Then the registry answers 200 with:
      | openapi      | <non-empty> |
      | info.version | <non-empty> |

  @metrics
  Scenario: the server serves its metrics
    When the runner reads /health
    And the runner reads /metrics
    Then the registry answers 200
    And the answer lists the metric http_requests_total
