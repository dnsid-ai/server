package scenarios

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func TestTileIndexPath(t *testing.T) {
	cases := []struct {
		index, width uint64
		want         string
	}{
		{0, 256, "000"},
		{0, 1, "000.p/1"},
		{5, 255, "005.p/255"},
		{999, 256, "999"},
		{1000, 256, "x001/000"},
		{1234067, 256, "x001/x234/067"},
		{1234067, 8, "x001/x234/067.p/8"},
	}
	for _, tc := range cases {
		if got := tileIndexPath(tc.index, tc.width); got != tc.want {
			t.Errorf("tileIndexPath(%d, %d) = %q, want %q", tc.index, tc.width, got, tc.want)
		}
	}
}

func TestOriginFromLogURL(t *testing.T) {
	cases := []struct {
		in, want string
		wantErr  bool
	}{
		{"https://registry.test", "registry.test", false},
		{"https://registry.test/", "registry.test", false},
		{"http://localhost:8080/log", "localhost:8080/log", false},
		{"https://log.example/a/b", "log.example/a/b", false},
		{"registry.test/log", "", true},
		{"", "", true},
	}
	for _, tc := range cases {
		got, err := originFromLogURL(tc.in)
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("originFromLogURL(%q) = %q, %v; want %q, err %v", tc.in, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestTiles(t *testing.T) {
	cases := []struct {
		size uint64
		want []tileAddress
	}{
		{0, nil},
		{1, []tileAddress{{0, 1}}},
		{256, []tileAddress{{0, 256}}},
		{257, []tileAddress{{0, 256}, {1, 1}}},
		{600, []tileAddress{{0, 256}, {1, 256}, {2, 88}}},
	}
	for _, tc := range cases {
		got := tiles(tc.size)
		if len(got) != len(tc.want) {
			t.Fatalf("tiles(%d) = %v, want %v", tc.size, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("tiles(%d) = %v, want %v", tc.size, got, tc.want)
			}
		}
	}
}

func TestParseEntryBundle(t *testing.T) {
	one := binary.BigEndian.AppendUint16(nil, 3)
	one = append(one, 'a', 'b', 'c')
	two := binary.BigEndian.AppendUint16(bytes.Clone(one), 0)

	entries, err := parseEntryBundle(two)
	if err != nil || len(entries) != 2 || string(entries[0]) != "abc" || len(entries[1]) != 0 {
		t.Fatalf("parseEntryBundle = %q, %v", entries, err)
	}
	if entries, err := parseEntryBundle(nil); err != nil || len(entries) != 0 {
		t.Fatalf("empty bundle = %q, %v", entries, err)
	}
	for name, b := range map[string][]byte{"stray byte": one[:1], "short entry": one[:4]} {
		if _, err := parseEntryBundle(b); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// TestMerkleRoot checks the RFC 6962 cases by hand: the empty tree, one
// leaf, two leaves, and a three-leaf tree that splits 2+1.
func TestMerkleRoot(t *testing.T) {
	empty := sha256.Sum256(nil)
	if got := merkleRoot(nil); !bytes.Equal(got, empty[:]) {
		t.Errorf("empty root = %x, want %x", got, empty)
	}
	a, b, c := leafHash([]byte("a")), leafHash([]byte("b")), leafHash([]byte("c"))
	if got := merkleRoot([][]byte{a}); !bytes.Equal(got, a) {
		t.Errorf("one-leaf root = %x, want the leaf %x", got, a)
	}
	ab := sha256.Sum256(append(append([]byte{1}, a...), b...))
	if got := merkleRoot([][]byte{a, b}); !bytes.Equal(got, ab[:]) {
		t.Errorf("two-leaf root = %x, want %x", got, ab)
	}
	abc := sha256.Sum256(append(append([]byte{1}, ab[:]...), c...))
	if got := merkleRoot([][]byte{a, b, c}); !bytes.Equal(got, abc[:]) {
		t.Errorf("three-leaf root = %x, want %x", got, abc)
	}
	wantLeaf := sha256.Sum256([]byte{0, 'a'})
	if !bytes.Equal(a, wantLeaf[:]) {
		t.Errorf("leafHash = %x, want %x", a, wantLeaf)
	}
}
