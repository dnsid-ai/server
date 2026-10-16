package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Files under the state directory.
const (
	configFile   = "config.json" // what up decided, read by every other command
	adminKeyFile = "admin.key"   // the admin API key, generated once
	dataDir      = "data"        // dnsid-server's --data
	tlsDir       = "tls"
	caCertFile   = "tls/ca.pem"
	caKeyFile    = "tls/ca.key"
	leafCertFile = "tls/leaf.pem"
	leafKeyFile  = "tls/leaf.key"
	serverPID    = "server.pid"
	frontPID     = "front.pid"
	serverLog    = "server.log"
	frontLog     = "front.log"
)

// defaultStateDir is where the state lives when --state is not given:
// $XDG_STATE_HOME/dnsid-devenv, or ~/.dnsid-devenv.
func defaultStateDir() (string, error) {
	if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" {
		return filepath.Join(xdg, "dnsid-devenv"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("finding the home directory for the state: %w", err)
	}
	return filepath.Join(home, ".dnsid-devenv"), nil
}

// stateDir is the --state value, or the default, as an absolute path.
func stateDir(flag string) (string, error) {
	dir := flag
	if dir == "" {
		var err error
		if dir, err = defaultStateDir(); err != nil {
			return "", err
		}
	}
	return filepath.Abs(dir)
}

// config is what up decided and the other commands read: the names, the
// addresses and the server binary. up resolves every port before writing
// it, so a value here is concrete.
type config struct {
	// Zone is the managed zone agents are registered under.
	Zone string `json:"zone"`
	// Entity is the accountable entity, the zone unless told otherwise.
	Entity string `json:"entity"`
	// BaseHost is the hostname of the base URL, which must resolve
	// through the system resolver too, so the runner can reach it.
	BaseHost string `json:"base_host"`
	// HTTPSListen is where the TLS front listens; its port is the base
	// URL's and the hosted port of the ku and ek URLs.
	HTTPSListen string `json:"https_listen"`
	// ResolverListen is where the resolver listens, UDP and TCP.
	ResolverListen string `json:"resolver_listen"`
	// ServerListen is dnsid-server's plain HTTP listener the front
	// forwards to, on loopback.
	ServerListen string `json:"server_listen"`
	// ServerDNSListen is dnsid-server's nameserver the resolver forwards
	// _dnsid queries to, on loopback.
	ServerDNSListen string `json:"server_dns_listen"`
	// Server is the dnsid-server binary up started.
	Server string `json:"server"`
}

// baseURL is the registry's origin: https on the base host at the front's
// port.
func (c config) baseURL() string {
	_, port, err := net.SplitHostPort(c.HTTPSListen)
	if err != nil {
		return "https://" + c.BaseHost
	}
	return "https://" + net.JoinHostPort(c.BaseHost, port)
}

// hostedPort is the front's port, the one written into the ku and ek
// URLs.
func (c config) hostedPort() string {
	_, port, _ := net.SplitHostPort(c.HTTPSListen)
	return port
}

// logPolicyURL is where the server publishes its log's policy document,
// which the SDKs take from configuration, never from a record.
func (c config) logPolicyURL() string {
	return c.baseURL() + "/log/dnsid-policy"
}

// frontIP is the address the resolver answers for the zone's names with:
// the front's listen address when it is one, else loopback.
func (c config) frontIP() net.IP {
	host, _, err := net.SplitHostPort(c.HTTPSListen)
	if err == nil {
		if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() && ip.To4() != nil {
			return ip.To4()
		}
	}
	return net.IPv4(127, 0, 0, 1)
}

// privateHosts is the DNSID_PRIVATE_HOSTS value: every name the SDKs
// might find resolving to loopback here, as exact names and a suffix for the
// zone, deduplicated.
func (c config) privateHosts() string {
	hosts := []string{c.BaseHost, "." + c.Zone}
	if c.Entity != c.Zone && !strings.HasSuffix(c.Entity, "."+c.Zone) {
		hosts = append(hosts, c.Entity)
	}
	return strings.Join(hosts, ",")
}

// tlsNames are the names the leaf certificate covers: the base host, the
// zone, every name one label below it, and the entity.
func (c config) tlsNames() []string {
	names := []string{c.BaseHost, c.Zone, "*." + c.Zone}
	if c.Entity != c.Zone {
		names = append(names, c.Entity)
	}
	return names
}

// loadConfig reads the config up wrote. A missing file is errNotUp.
func loadConfig(dir string) (config, error) {
	var c config
	data, err := os.ReadFile(filepath.Join(dir, configFile))
	if errors.Is(err, os.ErrNotExist) {
		return c, fmt.Errorf("%w: nothing is configured under %s", errNotUp, dir)
	}
	if err != nil {
		return c, fmt.Errorf("reading %s: %w", configFile, err)
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return c, fmt.Errorf("parsing %s: %w", filepath.Join(dir, configFile), err)
	}
	if _, err := url.Parse(c.baseURL()); err != nil || c.Zone == "" || c.HTTPSListen == "" {
		return c, fmt.Errorf("%s under %s is incomplete; run reset and up again", configFile, dir)
	}
	return c, nil
}

// errNotUp is matched when a command needs an environment up has not
// made.
var errNotUp = errors.New("dnsid-devenv is not set up; run dnsid-devenv up")

func saveConfig(dir string, c config) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, configFile), append(data, '\n'), 0o600)
}

// adminKeyLength is the size of the generated admin key before encoding:
// 32 random bytes, 43 characters of base64url, well over the server's
// minimum.
const adminKeyLength = 32

// loadOrCreateAdminKey returns the admin API key, generating it on the
// first call and keeping it in the state directory, mode 0600, so env
// prints the same key across down and up.
func loadOrCreateAdminKey(dir string) (string, error) {
	path := filepath.Join(dir, adminKeyFile)
	data, err := os.ReadFile(path)
	if err == nil {
		key := strings.TrimSpace(string(data))
		if key == "" {
			return "", fmt.Errorf("%s is empty; run reset", path)
		}
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("reading the admin key: %w", err)
	}
	var b [adminKeyLength]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generating the admin key: %w", err)
	}
	key := base64.RawURLEncoding.EncodeToString(b[:])
	if err := writeFileAtomic(path, []byte(key+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("writing the admin key: %w", err)
	}
	return key, nil
}

// writeFileAtomic writes data to path through a temporary file and a
// rename, so a crash leaves the old file or none.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // a no-op once renamed
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// normalizeName lower-cases a DNS name and drops its trailing dot. The
// server validates the name properly; here it only has to be stable.
func normalizeName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}
