package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/urfave/cli/v3"
)

// Defaults of up. The listen addresses are loopback on ports a user may
// bind; the zone is a name no public resolver answers for.
const (
	defaultZone           = "agents.localhost.test"
	defaultBaseHost       = "localhost"
	defaultHTTPSListen    = "127.0.0.1:8443"
	defaultResolverListen = "127.0.0.1:8453"
	loopbackAny           = "127.0.0.1:0"
)

// readyTimeout is how long up waits for the server and the front to
// answer before it gives up and stops them again.
const readyTimeout = 20 * time.Second

// upConfig is what the up flags say. An empty value means the saved
// configuration's, then the default, so a second up after down keeps the
// ports the first one chose.
type upConfig struct {
	zone           string
	entity         string
	httpsListen    string
	resolverListen string
	server         string
}

func upCommand(stateFlag *string) *cli.Command {
	var cfg upConfig
	return &cli.Command{
		Name:  "up",
		Usage: "start the server, the TLS front and the resolver",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "zone", Usage: "the managed zone agents are registered under (default: the saved one, else " + defaultZone + ")", Sources: cli.EnvVars("DNSID_DEVENV_ZONE"), Destination: &cfg.zone},
			&cli.StringFlag{Name: "entity", Usage: "the accountable entity, the gi of every record (default: the saved one, else the zone)", Sources: cli.EnvVars("DNSID_DEVENV_ENTITY"), Destination: &cfg.entity},
			&cli.StringFlag{Name: "https-listen", Usage: "address of the TLS front, whose port is the base URL's; port 0 picks a free one (default: the saved one, else " + defaultHTTPSListen + ")", Sources: cli.EnvVars("DNSID_DEVENV_HTTPS_LISTEN"), Destination: &cfg.httpsListen},
			&cli.StringFlag{Name: "resolver-listen", Usage: "address of the resolver, UDP and TCP; port 0 picks a free one (default: the saved one, else " + defaultResolverListen + ")", Sources: cli.EnvVars("DNSID_DEVENV_RESOLVER_LISTEN"), Destination: &cfg.resolverListen},
			&cli.StringFlag{Name: "server", Usage: "the dnsid-server binary to run (default: the one beside this binary, else the one on PATH)", Sources: cli.EnvVars("DNSID_DEVENV_SERVER"), Destination: &cfg.server},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if cmd.NArg() > 0 {
				return cli.Exit("up takes no arguments", exitUsage)
			}
			dir, err := stateDir(*stateFlag)
			if err != nil {
				return err
			}
			return up(ctx, dir, cfg, cmd.Writer)
		},
	}
}

// up prepares the state directory and starts the two processes, then
// waits until both answer. The server runs as a detached child rather
// than in this process so the environment exercises the real binary with
// its real flags, and so that it keeps running after up returns.
func up(ctx context.Context, dir string, flags upConfig, stdout io.Writer) (err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating the state directory: %w", err)
	}
	server, front, err := running(dir)
	if err != nil {
		return err
	}
	if server != 0 || front != 0 {
		return fmt.Errorf("dnsid-devenv is already up (state %s); run down first", dir)
	}
	for _, pidFile := range []string{serverPID, frontPID} {
		_ = os.Remove(filepath.Join(dir, pidFile)) // stale, from a crash or a reboot
	}

	saved, err := loadConfig(dir)
	if err != nil && !errors.Is(err, errNotUp) {
		return err
	}
	c, err := decide(ctx, flags, saved)
	if err != nil {
		return err
	}
	ca, err := loadOrCreateCA(dir)
	if err != nil {
		return err
	}
	if err := ca.issueLeaf(dir, c.tlsNames(), []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}); err != nil {
		return err
	}
	adminKey, err := loadOrCreateAdminKey(dir)
	if err != nil {
		return err
	}
	if err := saveConfig(dir, c); err != nil {
		return fmt.Errorf("writing %s: %w", configFile, err)
	}

	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("finding this binary: %w", err)
	}
	serverArgs := []string{"serve",
		"--listen", c.ServerListen,
		"--store", "sqlite",
		"--data", filepath.Join(dir, dataDir),
		"--base-url", c.baseURL(),
		"--zone", c.Zone,
		"--entity", c.Entity,
		"--dns-listen", c.ServerDNSListen,
		"--hosted-port", c.hostedPort(),
	}
	serverEnv := append(childEnv(), "DNSID_BOOTSTRAP_ADMIN_KEY="+adminKey)
	serverPid, serverExited, err := startDetached(dir, serverPID, serverLog, c.Server, serverArgs, serverEnv)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, stop(serverPid, serverProg))
		}
	}()
	frontPid, frontExited, err := startDetached(dir, frontPID, frontLog, self, []string{"--state", dir, "front"}, childEnv())
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, stop(frontPid, frontProg))
		}
	}()

	if err := waitReady(ctx, dir, c, serverExited, frontExited); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "dnsid-devenv is up\n  registry  %s\n  resolver  %s\n  zone      %s\n  entity    %s\n  state     %s\n\nRun  eval \"$(dnsid-devenv env)\"  to configure the SDKs and the runner.\n",
		c.baseURL(), c.ResolverListen, c.Zone, c.Entity, dir)
	return nil
}

// decide turns the flags and the saved configuration into the one up
// runs with: a flag wins, then what the last up decided, then the
// default. The server's own two listeners are always fresh free ports,
// since nothing outside the state directory refers to them.
func decide(ctx context.Context, flags upConfig, saved config) (config, error) {
	c := config{
		Zone:     normalizeName(cmp.Or(flags.zone, saved.Zone, defaultZone)),
		BaseHost: cmp.Or(saved.BaseHost, defaultBaseHost),
	}
	c.Entity = normalizeName(cmp.Or(flags.entity, saved.Entity, c.Zone))
	if c.Zone == "" || c.Entity == "" {
		return c, errors.New("--zone and --entity must be names")
	}
	var err error
	if c.HTTPSListen, err = concreteAddr(ctx, cmp.Or(flags.httpsListen, saved.HTTPSListen, defaultHTTPSListen)); err != nil {
		return c, fmt.Errorf("--https-listen: %w", err)
	}
	if c.ResolverListen, err = concreteAddr(ctx, cmp.Or(flags.resolverListen, saved.ResolverListen, defaultResolverListen)); err != nil {
		return c, fmt.Errorf("--resolver-listen: %w", err)
	}
	if c.ServerListen, err = concreteAddr(ctx, loopbackAny); err != nil {
		return c, err
	}
	if c.ServerDNSListen, err = concreteAddr(ctx, loopbackAny); err != nil {
		return c, err
	}
	if c.Server, err = findServer(cmp.Or(flags.server, saved.Server)); err != nil {
		return c, err
	}
	return c, nil
}

// concreteAddr returns addr with a port of 0 replaced by one that was
// free a moment ago, so it can be written down and handed to a child
// process. Any other address is returned as it is, once it parses.
func concreteAddr(ctx context.Context, addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	if port != "0" {
		return addr, nil
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer ln.Close()
	_, port, err = net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(host, port), nil
}

// findServer is the dnsid-server binary to run: the one named, else the
// one beside this binary, else the one on PATH.
func findServer(named string) (string, error) {
	if named != "" {
		if _, err := os.Stat(named); err != nil {
			return "", fmt.Errorf("--server %q: %w", named, err)
		}
		return named, nil
	}
	if self, err := os.Executable(); err == nil {
		beside := filepath.Join(filepath.Dir(self), serverProg)
		if _, err := os.Stat(beside); err == nil {
			return beside, nil
		}
	}
	path, err := exec.LookPath(serverProg)
	if err != nil {
		return "", fmt.Errorf("no %s binary beside this one or on PATH; build it with make build or name it with --server", serverProg)
	}
	return path, nil
}

// childEnv is the environment the children start with: this process's,
// minus every DNSID_* variable, so a value in the developer's shell never
// changes what the server or the front does; up passes everything they
// need as flags, and the admin key as its own variable.
func childEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "DNSID_") {
			env = append(env, kv)
		}
	}
	return env
}

// waitReady polls the front for the server's health and the resolver for
// the zone until both answer, a child exits, or the deadline passes.
func waitReady(ctx context.Context, dir string, c config, serverExited, frontExited <-chan error) error {
	pool, err := caPool(dir)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, c.ResolverListen)
	}}
	deadline := time.Now().Add(readyTimeout)
	healthy, resolving := false, false
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-serverExited:
			return fmt.Errorf("dnsid-server exited at start; its log ends with:\n%s", tail(filepath.Join(dir, serverLog), 10))
		case <-frontExited:
			return fmt.Errorf("the front exited at start; its log ends with:\n%s", tail(filepath.Join(dir, frontLog), 10))
		default:
		}
		if !healthy {
			healthy = healthOK(ctx, client, c.baseURL()+"/health")
		}
		if !resolving {
			lookupCtx, cancel := context.WithTimeout(ctx, time.Second)
			ips, err := resolver.LookupIPAddr(lookupCtx, c.Zone+".")
			cancel()
			resolving = err == nil && len(ips) > 0
		}
		if healthy && resolving {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("not ready after %s (health %v, resolver %v); see %s and %s", readyTimeout, healthy, resolving, filepath.Join(dir, serverLog), filepath.Join(dir, frontLog))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func healthOK(ctx context.Context, client *http.Client, url string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
