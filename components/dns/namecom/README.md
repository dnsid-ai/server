# namecom

The DNS provider plugin for a domain hosted at Name.com. [The `dns` block](../../../docs/configuration.md#the-dns-block) describes its settings.

## Test against a real account

`go test` runs the provider contract, `dnsprovidertest.Run`, against an in-process fake of the Name.com API. `TestLive` runs the same contract against a real account. It is skipped unless `DNSID_TEST_NAMECOM_TOKEN` is set, so CI never runs it.

```sh
export DNSID_TEST_NAMECOM_USERNAME=operator
export DNSID_TEST_NAMECOM_TOKEN=...                       # the account's API token
export DNSID_TEST_NAMECOM_DOMAIN=example.com              # the Name.com domain
export DNSID_TEST_NAMECOM_ZONE=dnsid-test.example.com     # a zone at or under it, set aside for testing
export DNSID_TEST_NAMECOM_OTHER_ZONE=dnsid-other.example.com  # optional: a second zone
export DNSID_TEST_NAMECOM_URL=https://api.dev.name.com    # optional: the sandbox; production when unset
go test ./components/dns/namecom -run TestLive -v
```

| Variable | Required | Meaning |
|---|---|---|
| `DNSID_TEST_NAMECOM_TOKEN` | yes | The API token. Without it the test is skipped. |
| `DNSID_TEST_NAMECOM_USERNAME` | yes | The account's username. |
| `DNSID_TEST_NAMECOM_ZONE` | yes | The zone the contract publishes into. |
| `DNSID_TEST_NAMECOM_DOMAIN` | when the zone is under the domain | The Name.com domain; defaults to the zone. |
| `DNSID_TEST_NAMECOM_OTHER_ZONE` | no | A second zone under the same domain, for the cases that use two. |
| `DNSID_TEST_NAMECOM_URL` | no | The API's address; defaults to `https://api.name.com`. |

The run creates and deletes records in the zone's names, its apex included, and removes what it published when each case ends. Give it a zone that holds nothing, such as a fresh name under the domain: the apex cases stop if the zone's own name already has records. One run uses about 300 requests with two zones, about a tenth of Name.com's limit of 3,000 an hour. Run one at a time per zone. A run that dies partway can leave records named `alice-…`, `bob-…` or `carol-…`, or the `_dnsid.<zone>` TXT and the address record at the zone's own name, for you to delete by hand. Until the last two are gone, every later run's apex cases stop.
