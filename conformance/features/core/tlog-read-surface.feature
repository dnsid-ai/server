Feature: tlog-read-surface
  A registry serves its transparency log under the prefix the agent's
  status names in publication_config.log_ref. The spec suite checks
  that the checkpoint and the tiles verify; this feature checks how the
  read surface refuses what it does not serve. A tile or entry bundle
  the log has not written, and a path that is not a tile's, is 404 in
  the error shape. The log is read-only, so every other method is 405
  with an Allow header naming GET alone.

  Background:
    Given the runner holds a fresh operational key
    And it has registered a managed agent with that key

  @tlog-not-found
  Scenario Outline: a path the log does not serve is refused: <case>
    When it fetches "<path>" under the log its status names
    Then the registry refuses with 404 "not_found"

    Examples:
      | case                             | path                  |
      | a hash tile not written yet      | tile/0/x999/x999/999  |
      | an entry bundle not written yet  | tile/entries/x999/999 |
      | a tile index that does not parse | tile/0/abc            |
      | a tile level above 63            | tile/64/000           |

  @tlog-read-only
  Scenario Outline: the log is read with GET alone: <case>
    When it posts to "<path>" under the log its status names
    Then the registry refuses with 405 "method_not_allowed"
    And the answer allows GET alone

    Examples:
      | case            | path             |
      | the checkpoint  | checkpoint       |
      | the policy      | dnsid-policy     |
      | a hash tile     | tile/0/000       |
      | an entry bundle | tile/entries/000 |
