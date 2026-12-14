// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Command remote-tlog creates development keys and configuration for the Compose overlay.
package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"

	"github.com/lestrrat-go/jwx/v3/jwk"
	formatnote "github.com/transparency-dev/formats/note"
	"golang.org/x/crypto/ssh"
	"golang.org/x/mod/sumdb/note"

	signerfile "github.com/dnsid-ai/server/components/signer/file"
	shared "github.com/dnsid-ai/server/components/tlog"
)

const dir = "dev/remote-tlog/state"

func main() {
	if err := setup(); err != nil {
		log.Fatal(err)
	}
}

func setup() error {
	prefix := "https://127.0.0.1:8080/tlog"
	if len(os.Args) == 2 {
		prefix = os.Args[1]
	} else if len(os.Args) != 1 {
		return fmt.Errorf("usage: go run ./dev/remote-tlog [public-prefix]")
	}
	origin, _, err := shared.Origin(prefix, "public")
	if err != nil {
		return err
	}
	u, err := url.Parse(prefix)
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return fmt.Errorf("create %s (existing keys are never replaced): %w", dir, err)
	}
	write := func(name string, data []byte, mode os.FileMode) error {
		return os.WriteFile(filepath.Join(dir, name), data, mode)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sshKey, err := ssh.MarshalPrivateKey(priv, "development witness")
	if err != nil {
		return err
	}
	if err := write("witness.key", pem.EncodeToMemory(sshKey), 0o600); err != nil {
		return err
	}
	vkey, err := note.NewEd25519VerifierKey("witness.registry.test", pub)
	if err != nil {
		return err
	}
	witness, err := formatnote.VKeyToCosignatureV1(vkey)
	if err != nil {
		return err
	}
	for _, log := range []struct{ name, origin string }{{"log", origin}, {"index", origin + "/index"}} {
		skey, vkey, err := note.GenerateKey(rand.Reader, log.origin)
		if err != nil {
			return err
		}
		if err := write(log.name+".key", []byte(skey+"\n"), 0o600); err != nil {
			return err
		}
		if err := write(log.name+".vkey", []byte(vkey+"\n"), 0o644); err != nil {
			return err
		}
		policy := fmt.Sprintf("log %s\nwitness local %s http://witness:7380\nquorum local\n", vkey, witness)
		if err := write(log.name+"-policy.txt", []byte(policy), 0o644); err != nil {
			return err
		}
	}
	signer, err := signerfile.Open(filepath.Join(dir, "entity.json"))
	if err != nil {
		return err
	}
	raw, err := signer.PublicJWK().MarshalJSON()
	if err != nil {
		return err
	}
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return err
	}
	thumb, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return err
	}
	if err := write("whitelist.txt", []byte("registry.test "+base64.RawURLEncoding.EncodeToString(thumb)+"\n"), 0o644); err != nil {
		return err
	}
	config := fmt.Sprintf(`zone: test
entity: registry.test
external_url: https://%s
resume_interval: 1s
store:
  name: sqlite
  config:
    path: /data/registry.db
auth:
  name: anonymous
signer:
  name: file
  config:
    path: /etc/tlog/entity.json
dns:
  name: zonefile
  config:
    zones: [apex.example.test]
tlog:
  name: remote
  config:
    prefix: %s
    url: http://tlog:8080
    policy: /etc/tlog/log-policy.txt
`, u.Host, prefix)
	if err := write("server.yaml", []byte(config), 0o644); err != nil {
		return err
	}
	fmt.Printf("Created %s for %s. Keep these development keys with the Compose volumes.\n", dir, prefix)
	return nil
}
