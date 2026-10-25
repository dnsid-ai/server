Feature: record-published
  A registry publishes one signed _dnsid TXT record at _dnsid.<agent> for
  each agent. A relying party resolves it, parses it with dnsid-go, and
  verifies its signature against the entity key the record names in ek
  before it follows any URL in it. The runner reaches the record the same
  way: through the resolver it was given, with no knowledge of how the
  registry is operated.

  The Background holds the record only when exactly one TXT record is
  there and it parses. The record must validate for the agent's name as
  dnsid-go validates one: v is the current profile, ku is an https URL
  on the agent's own name, ek is an https URL on the gi host or a name
  under it, su is an https URL, lr parses as a log reference, and sg is
  a bare Ed25519 signature over the canonical content by the key the ek
  document serves.

  Background:
    Given the runner holds the agent's _dnsid record

  @record-published
  Scenario: the record is one signed TXT record naming the agent's documents
    When the runner fetches the ek document the record names
    Then the record validates for the agent and its signature verifies against the key the ek document serves
