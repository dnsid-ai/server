package scenarios

import (
	"bytes"
	"context"
	"fmt"
	"net/http"

	"github.com/dnsid-ai/server/conformance"
)

// logTiles reads the whole tree the checkpoint describes through the
// tile resources, as a verifier replaying a stream does. It reads every
// level-0 hash tile and every entry bundle, and checks the leaf hashes
// against the entries and the root against the checkpoint. It appends
// nothing: an empty log, with a checkpoint of size 0 and no tiles,
// passes. A tile beyond the tree must be 404, so a client can tell "not
// yet" from a broken log.
func logTiles() *conformance.Scenario {
	var (
		prefix string
		body   checkpointBody
		hashes [][]byte
	)
	return &conformance.Scenario{
		ID:      "log-tiles",
		Suite:   conformance.SuiteSpec,
		SpecRef: "8.2",
		Tags:    []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{
				Name: "fetch-checkpoint",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if prefix, err = logURL(ctx, t); err != nil {
						return err
					}
					resp, err := getLogResource(ctx, t, prefix+logCheckpointPath, http.StatusOK, checkpointMediaType)
					if err != nil {
						return err
					}
					text, err := unsignedCheckpointText(resp.Body)
					if err != nil {
						return err
					}
					body, err = parseCheckpointBody(text)
					return err
				},
			},
			{
				Name: "level-0-tiles",
				Run: func(ctx context.Context, t *conformance.Target) error {
					if body.Size == 0 {
						_, err := getLogResource(ctx, t, prefix+logTilePrefix+tileIndexPath(0, tileWidth), http.StatusNotFound, "")
						return err
					}
					hashes = nil
					for _, a := range tiles(body.Size) {
						u := prefix + logTilePrefix + a.path()
						resp, err := getLogResource(ctx, t, u, http.StatusOK, tileMediaType)
						if err != nil {
							return err
						}
						n := uint64(len(resp.Body)) / hashSize
						// A partial tile may be answered with the full tile
						// after the log has grown past it.
						if uint64(len(resp.Body))%hashSize != 0 || n < a.Width || n > tileWidth {
							return fmt.Errorf("GET %s is %d bytes, want %d hashes of %d bytes", u, len(resp.Body), a.Width, hashSize)
						}
						for i := range a.Width {
							hashes = append(hashes, resp.Body[i*hashSize:(i+1)*hashSize])
						}
					}
					return nil
				},
			},
			{
				Name: "entries-match-tiles",
				Run: func(ctx context.Context, t *conformance.Target) error {
					if body.Size == 0 {
						_, err := getLogResource(ctx, t, prefix+logEntriesPrefix+tileIndexPath(0, tileWidth), http.StatusNotFound, "")
						return err
					}
					for _, a := range tiles(body.Size) {
						u := prefix + logEntriesPrefix + a.path()
						resp, err := getLogResource(ctx, t, u, http.StatusOK, tileMediaType)
						if err != nil {
							return err
						}
						entries, err := parseEntryBundle(resp.Body)
						if err != nil {
							return fmt.Errorf("GET %s: %w", u, err)
						}
						if uint64(len(entries)) < a.Width {
							return fmt.Errorf("GET %s holds %d entries, want %d", u, len(entries), a.Width)
						}
						for i := range a.Width {
							if got, want := leafHash(entries[i]), hashes[a.Index*tileWidth+i]; !bytes.Equal(got, want) {
								return fmt.Errorf("entry %d hashes to %x but the level-0 tile holds %x", a.Index*tileWidth+i, got, want)
							}
						}
					}
					return nil
				},
			},
			{
				Name: "root-matches-checkpoint",
				Run: func(context.Context, *conformance.Target) error {
					if got := merkleRoot(hashes); !bytes.Equal(got, body.Root) {
						return fmt.Errorf("tree of %d leaves has root %x but the checkpoint says %x", len(hashes), got, body.Root)
					}
					return nil
				},
			},
			{
				Name: "missing-tile-is-404",
				Run: func(ctx context.Context, t *conformance.Target) error {
					beyond := tileIndexPath(body.Size/tileWidth+1, tileWidth)
					for _, u := range []string{prefix + logTilePrefix + beyond, prefix + logEntriesPrefix + beyond} {
						if _, err := getLogResource(ctx, t, u, http.StatusNotFound, ""); err != nil {
							return err
						}
					}
					return nil
				},
			},
		},
	}
}
