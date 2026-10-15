# dnsprovidertest

The contract every `registry.DNSProvider` honours, as one test suite. A
provider's own tests call it with a function that opens a fresh provider
holding no records:

```go
func TestMemoryDNSProvider(t *testing.T) {
	dnsprovidertest.Run(t, func(*testing.T) registry.DNSProvider {
		return &registry.MemoryDNSProvider{}
	})
}
```

`open` is called once per subtest and may register cleanup with the `t` it
is given, so a zone-file provider can write into a temporary directory per
case and a hosted-zone provider can stand up a fake per case.

## What it checks

- `PublishRecord` creates a record and `UpdateRecord` replaces it, as often
  as asked.
- Publishing an agent that already has a record is `ErrAlreadyExists`, and
  the first record survives.
- Updating or removing an agent with no record is `ErrNotFound`, and the
  refused call creates nothing.
- After `RemoveRecord` the agent has no record; it can be published again.
- One agent's record is not another's: update and remove by a different
  name do not find it or touch it.
- A cancelled context is refused by every method with `context.Canceled`
  before anything changes.

The suite sees the provider only through the interface, so it cannot read a
record back. What a published record looks like where it lands is checked
by the provider's own tests: `registry` reads the memory provider's
records, and `dnsserver` serves them.

## Touchpoints

- Imports: `registry` and the standard library, nothing else.
- Imported by: the tests of `registry` (memory provider) and of each
  package under `dnsprovider/`.

## Tests

The package has no tests of its own; it is run through the providers.

```bash
go test ./registry/        # memory provider
```
