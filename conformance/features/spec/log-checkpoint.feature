Feature: log-checkpoint
  The _dnsid record names the registry's transparency log in lr. A
  relying party builds its trust in the log from the policy document the
  log publishes under its prefix, then reads the log's checkpoint, the
  signed statement of the tree's size and root hash. The checkpoint must
  carry the log's signature under the key the policy names and the
  witness cosignatures the policy's quorum requires, each with a
  timestamp that is neither in the future nor older than the ten minutes
  dnsid-go allows, and its origin must be the one the prefix derives.
  The runner does not know how many entries the log holds: an empty tree
  verifies the same way as one with entries.

  Background:
    Given the runner holds the agent's _dnsid record

  @log-checkpoint
  Scenario: the checkpoint the record's lr names verifies under the log's policy
    When the runner fetches the policy document and the checkpoint the record's lr names
    Then the checkpoint verifies under the policy
