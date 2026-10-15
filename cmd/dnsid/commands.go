package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/urfave/cli/v3"

	"github.com/dnsid-ai/server/client"
)

// fqdnArg is the one positional argument every command but register
// takes: the agent's name as the registry assigned it.
func fqdnArg(cmd *cli.Command) (string, error) {
	if cmd.NArg() != 1 {
		return "", cli.Exit(fmt.Sprintf("usage: dnsid %s FQDN", cmd.Name), exitUsage)
	}
	return cmd.Args().First(), nil
}

// status fetches the agent's status document, the one read every command
// that reports an agent ends with.
func status(ctx context.Context, cfg config, c *client.ClientWithResponses, fqdn string) (*client.AgentDetail, error) {
	resp, err := c.GetAgentStatusWithResponse(ctx, fqdn)
	if err != nil {
		return nil, transport(cfg, err)
	}
	if resp.JSON200 == nil {
		return nil, refusal(resp.StatusCode(), resp.Body)
	}
	return resp.JSON200, nil
}

func printDetail(cfg config, w io.Writer, d *client.AgentDetail) error {
	if cfg.json {
		return writeJSON(w, d)
	}
	return detailFields(d).write(w)
}

func printLifecycle(cfg config, w io.Writer, l *client.LifecycleResponse) error {
	if cfg.json {
		return writeJSON(w, l)
	}
	return lifecycleFields(l).write(w)
}

// registered is what register prints: where the key went and the agent's
// status document, which carries the challenge to answer.
type registered struct {
	KeyFile string              `json:"key_file"`
	Agent   *client.AgentDetail `json:"agent"`
}

func registerCommand(cfg *config) *cli.Command {
	return &cli.Command{
		Name:      "register",
		Usage:     "generate an operational key into the key file and register a managed agent",
		ArgsUsage: "[NAME]",
		Description: "Generates an Ed25519 operational key into --key-file, refusing to overwrite one, and registers " +
			"a managed agent under the registry's zone: NAME below the zone when given, otherwise a name the registry picks. " +
			"Prints the FQDN and the challenge to answer; the key file is removed again when the registry refuses.",
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if cmd.NArg() > 1 {
				return cli.Exit("usage: dnsid register [NAME]", exitUsage)
			}
			return register(ctx, *cfg, cmd.Args().First(), cmd.Writer)
		},
	}
}

func register(ctx context.Context, cfg config, name string, w io.Writer) error {
	c, err := newClient(cfg)
	if err != nil {
		return err
	}
	if _, err := os.Stat(cfg.keyFile); err == nil {
		return fmt.Errorf("key file %s already exists; pass --key-file to put this agent's key elsewhere, or remove it to generate a new key", cfg.keyFile)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("checking key file %s: %w", cfg.keyFile, err)
	}
	keys, err := dnsid.LoadOrCreateLocalKeyProvider(cfg.keyFile, dnsid.JoseAlgEdDSA)
	if err != nil {
		return fmt.Errorf("generating the operational key: %w", err)
	}
	publicKey, err := publicJWK(keys)
	if err != nil {
		return err
	}
	resp, err := c.CreateAgentWithResponse(ctx, nil, client.CreateAgentRequest{
		Name:      name,
		Managed:   true,
		PublicKey: publicKey,
	})
	if err != nil {
		os.Remove(cfg.keyFile)
		return transport(cfg, err)
	}
	if resp.JSON201 == nil {
		os.Remove(cfg.keyFile)
		return refusal(resp.StatusCode(), resp.Body)
	}
	detail, err := status(ctx, cfg, c, resp.JSON201.Domain)
	if err != nil {
		return fmt.Errorf("%s is registered with the key in %s, but reading its status failed: %w", resp.JSON201.Domain, cfg.keyFile, err)
	}
	if cfg.json {
		return writeJSON(w, registered{KeyFile: cfg.keyFile, Agent: detail})
	}
	return append(fields{{"key file", cfg.keyFile}}, detailFields(detail)...).write(w)
}

// publicJWK is the key provider's active public key in the shape the
// request body carries.
func publicJWK(keys *dnsid.LocalKeyProvider) (client.JWK, error) {
	key := keys.JWK()
	if key == nil {
		return nil, errors.New("the key file has no active key")
	}
	raw, err := json.Marshal(key)
	if err != nil {
		return nil, fmt.Errorf("encoding the public key: %w", err)
	}
	var jwk client.JWK
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return nil, fmt.Errorf("encoding the public key: %w", err)
	}
	return jwk, nil
}

func statusCommand(cfg *config) *cli.Command {
	return &cli.Command{
		Name:      "status",
		Usage:     "print the agent's status document",
		ArgsUsage: "FQDN",
		Action: func(ctx context.Context, cmd *cli.Command) error {
			fqdn, err := fqdnArg(cmd)
			if err != nil {
				return err
			}
			c, err := newClient(*cfg)
			if err != nil {
				return err
			}
			detail, err := status(ctx, *cfg, c, fqdn)
			if err != nil {
				return err
			}
			return printDetail(*cfg, cmd.Writer, detail)
		},
	}
}

func challengeCommand(cfg *config) *cli.Command {
	return &cli.Command{
		Name:      "challenge",
		Usage:     "sign the outstanding challenge with the key file and submit it",
		ArgsUsage: "FQDN",
		Description: "Reads the agent's status for the nonce, signs it with the operational key in --key-file, submits the " +
			"answer and prints the status afterwards, which is READY once the registry accepted it.",
		Action: func(ctx context.Context, cmd *cli.Command) error {
			fqdn, err := fqdnArg(cmd)
			if err != nil {
				return err
			}
			return challenge(ctx, *cfg, fqdn, cmd.Writer)
		},
	}
}

func challenge(ctx context.Context, cfg config, fqdn string, w io.Writer) error {
	c, err := newClient(cfg)
	if err != nil {
		return err
	}
	keys, err := dnsid.NewLocalKeyProvider(cfg.keyFile)
	if err != nil {
		return fmt.Errorf("reading key file %s: %w", cfg.keyFile, err)
	}
	detail, err := status(ctx, cfg, c, fqdn)
	if err != nil {
		return err
	}
	if detail.Challenge == "" {
		return fmt.Errorf("%s has no outstanding challenge (status %s, state %s)", fqdn, detail.Status, detail.ProtocolStatus.State)
	}
	sig, err := keys.Sign([]byte(detail.Challenge))
	if err != nil {
		return fmt.Errorf("signing the challenge: %w", err)
	}
	resp, err := c.SubmitChallengeWithResponse(ctx, fqdn, client.ChallengeRequest{
		Nonce:     detail.Challenge,
		Signature: base64.RawURLEncoding.EncodeToString(sig.Signature),
	})
	if err != nil {
		return transport(cfg, err)
	}
	if resp.StatusCode() != http.StatusAccepted {
		return refusal(resp.StatusCode(), resp.Body)
	}
	detail, err = status(ctx, cfg, c, fqdn)
	if err != nil {
		return fmt.Errorf("the challenge was accepted, but reading the status afterwards failed: %w", err)
	}
	return printDetail(cfg, w, detail)
}

func eventsCommand(cfg *config) *cli.Command {
	var limit int
	var cursor string
	return &cli.Command{
		Name:      "events",
		Usage:     "list the agent's lifecycle events, newest first",
		ArgsUsage: "FQDN",
		Flags: []cli.Flag{
			&cli.IntFlag{Name: "limit", Usage: "events per page", Value: 50, Destination: &limit, Local: true},
			&cli.StringFlag{Name: "cursor", Usage: "the next cursor of the previous page", Destination: &cursor, Local: true},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			fqdn, err := fqdnArg(cmd)
			if err != nil {
				return err
			}
			if limit < 1 {
				return cli.Exit("--limit must be at least 1", exitUsage)
			}
			c, err := newClient(*cfg)
			if err != nil {
				return err
			}
			resp, err := c.ListAgentEventsWithResponse(ctx, fqdn, &client.ListAgentEventsParams{Limit: limit, Cursor: cursor})
			if err != nil {
				return transport(*cfg, err)
			}
			if resp.JSON200 == nil {
				return refusal(resp.StatusCode(), resp.Body)
			}
			if cfg.json {
				return writeJSON(cmd.Writer, resp.JSON200)
			}
			return writeEvents(cmd.Writer, resp.JSON200)
		},
	}
}

func retireCommand(cfg *config) *cli.Command {
	return &cli.Command{
		Name:      "retire",
		Usage:     "retire an active agent; its key stays published, its record is withdrawn",
		ArgsUsage: "FQDN",
		Action: func(ctx context.Context, cmd *cli.Command) error {
			fqdn, err := fqdnArg(cmd)
			if err != nil {
				return err
			}
			c, err := newClient(*cfg)
			if err != nil {
				return err
			}
			resp, err := c.RetireAgentWithResponse(ctx, fqdn, client.RetireAgentRequest{AgentID: fqdn})
			if err != nil {
				return transport(*cfg, err)
			}
			if resp.JSON200 == nil {
				return refusal(resp.StatusCode(), resp.Body)
			}
			return printLifecycle(*cfg, cmd.Writer, resp.JSON200)
		},
	}
}

func revokeCommand(cfg *config) *cli.Command {
	var reason string
	return &cli.Command{
		Name:      "revoke",
		Usage:     "revoke an agent that is not yet terminal",
		ArgsUsage: "FQDN",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:        "reason",
				Usage:       fmt.Sprintf("why: %s or %s", client.OwnerRequest, client.KeyCompromise),
				Value:       string(client.OwnerRequest),
				Destination: &reason,
				Local:       true,
			},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			fqdn, err := fqdnArg(cmd)
			if err != nil {
				return err
			}
			r := client.RevokeAgentRequestReason(reason)
			if !r.Valid() {
				return cli.Exit(fmt.Sprintf("--reason %q must be %s or %s", reason, client.OwnerRequest, client.KeyCompromise), exitUsage)
			}
			c, err := newClient(*cfg)
			if err != nil {
				return err
			}
			resp, err := c.RevokeAgentWithResponse(ctx, fqdn, client.RevokeAgentRequest{AgentID: fqdn, Reason: r})
			if err != nil {
				return transport(*cfg, err)
			}
			if resp.JSON200 == nil {
				return refusal(resp.StatusCode(), resp.Body)
			}
			return printLifecycle(*cfg, cmd.Writer, resp.JSON200)
		},
	}
}
