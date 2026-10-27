Feature: log-issuance-entry
  An active agent's identity was issued in the transparency log: the
  record's lr names the agent's stream in the log, and the stream holds
  the agent's ISSUANCE entry, the lifecycle event that binds the agent's
  name to its operational key under the accountable entity, signed by the
  entity key and countersigned by the operational key. A relying party
  reads the stream through the C2SP read surface, proves each entry's
  inclusion against the checkpoint under the log's policy, and checks
  that the keys the entry names are the ones the record's ku and ek
  documents serve, so the key it verifies signatures with is the one the
  entity issued. The runner reads the log the way dnsid-go's scanner
  does and expects exactly one ISSUANCE entry in the stream, since a
  stream is one identity instance.

  Background:
    Given the runner holds the agent's _dnsid record

  @log-issuance-entry
  Scenario: the stream the record's lr names holds the agent's ISSUANCE entry
    When the runner reads the log the record's lr names
    Then it holds an ISSUANCE entry for the agent whose keys are the ones the record's ku and ek documents serve, with an inclusion proof the policy accepts
