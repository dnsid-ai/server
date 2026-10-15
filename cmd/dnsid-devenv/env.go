package main

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/urfave/cli/v3"
)

func envCommand(stateFlag *string) *cli.Command {
	return &cli.Command{
		Name:  "env",
		Usage: "print the environment the DNSid SDKs and the conformance runner read, as shell exports",
		Description: "Prints one export per line for eval: the registry's base URL and admin API key, the resolver's address, " +
			"the CA file and the names that may resolve to loopback, under the names dnsid-go's config package reads " +
			"(DNSID_REGISTRY_URL, DNSID_API_KEY, DNSID_DNS_SERVER, DNSID_CA_BUNDLE, DNSID_PRIVATE_HOSTS) " +
			"and the names dnsid-conformance reads (DNSID_CONFORMANCE_BASE_URL, _API_KEY, _RESOLVER, _CA_FILE), " +
			"plus DNSID_REGISTRY for the dnsid command and DNSID_DEVENV_STATE and DNSID_DEVENV_ZONE for this one.",
		Action: func(_ context.Context, cmd *cli.Command) error {
			if cmd.NArg() > 0 {
				return cli.Exit("env takes no arguments", exitUsage)
			}
			dir, err := stateDir(*stateFlag)
			if err != nil {
				return err
			}
			return env(dir, cmd.Writer)
		},
	}
}

// env prints the exports. It needs no running process, only what up
// wrote, so a shell can be configured before or after the environment is
// brought back up.
func env(dir string, stdout io.Writer) error {
	c, err := loadConfig(dir)
	if err != nil {
		return err
	}
	adminKey, err := loadOrCreateAdminKey(dir)
	if err != nil {
		return err
	}
	for _, kv := range exports(dir, c, adminKey) {
		fmt.Fprintf(stdout, "export %s=%s\n", kv[0], shellQuote(kv[1]))
	}
	return nil
}

// exports is the variable list env prints, in order. DNSID_LOG_POLICY_URL
// is left out on purpose: with log trust configured dnsid-go's verifier
// requires the agent's ISSUANCE entry in the log and a timestamped
// checkpoint, which the server does not publish yet; config.logPolicyURL
// says where the document is for when it does.
func exports(dir string, c config, adminKey string) [][2]string {
	caFile := filepath.Join(dir, caCertFile)
	return [][2]string{
		{"DNSID_REGISTRY_URL", c.baseURL()},
		{"DNSID_REGISTRY", c.baseURL()},
		{"DNSID_API_KEY", adminKey},
		{"DNSID_DNS_SERVER", c.ResolverListen},
		{"DNSID_CA_BUNDLE", caFile},
		{"DNSID_PRIVATE_HOSTS", c.privateHosts()},
		{"DNSID_CONFORMANCE_BASE_URL", c.baseURL()},
		{"DNSID_CONFORMANCE_API_KEY", adminKey},
		{"DNSID_CONFORMANCE_RESOLVER", c.ResolverListen},
		{"DNSID_CONFORMANCE_CA_FILE", caFile},
		{"DNSID_DEVENV_STATE", dir},
		{"DNSID_DEVENV_ZONE", c.Zone},
	}
}

// shellQuote quotes a value for a POSIX shell: single quotes, with any
// single quote in the value closed, escaped and reopened.
func shellQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}
