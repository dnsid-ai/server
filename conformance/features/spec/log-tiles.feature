Feature: log-tiles
  The log's entries are served as the C2SP tiled-log read surface under
  the prefix the record's lr names: hash tiles at tile/{L}/{N} and entry
  bundles at tile/entries/{N}, a partial tile with the suffix .p/{W}. A
  relying party rebuilds the Merkle tree from the entry bundles and the
  level-zero tiles and checks that its root is the one the checkpoint
  signs, which is how it knows the entries it read are the ones the log
  committed to. The runner reads the log the way dnsid-go's scanner
  does. An empty log has no tiles, and its checkpoint signs the root of
  the empty tree.

  Background:
    Given the runner holds the agent's _dnsid record

  @log-tiles
  Scenario: the tiles and entry bundles reproduce the root the checkpoint signs
    When the runner reads the log's tiles and entry bundles the record's lr names
    Then they reproduce the checkpoint's root
