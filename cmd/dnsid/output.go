package main

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/dnsid-ai/server/client"
)

// fields prints label/value pairs in two aligned columns, skipping empty
// values, which is how every text document is shown.
type fields [][2]string

func (f fields) write(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, kv := range f {
		if kv[1] == "" {
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\n", kv[0], kv[1])
	}
	return tw.Flush()
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// detailFields is the text form of an agent's status document: the SDK
// status and the spec state side by side, the challenge while there is
// one, the reason once revoked.
func detailFields(d *client.AgentDetail) fields {
	return fields{
		{"fqdn", d.Domain},
		{"status", d.Status},
		{"state", string(d.ProtocolStatus.State)},
		{"last transition", stamp(d.ProtocolStatus.LastTransitionAt)},
		{"challenge", d.Challenge},
		{"challenge expires", stamp(d.ChallengeExpiresAt)},
		{"revocation reason", d.ProtocolStatus.RevocationReason},
		{"revoked at", stamp(d.RevokedAt)},
		{"operational key", d.PublicationConfig.KuURL},
		{"status url", d.StatusURL},
	}
}

func lifecycleFields(l *client.LifecycleResponse) fields {
	return fields{
		{"fqdn", l.ID},
		{"status", l.Status},
		{"note", l.StatusNote},
	}
}

// writeEvents prints one line per event, newest first as the registry
// pages them: time, type, the transition and the reason from details,
// then the actor.
func writeEvents(w io.Writer, page *client.EventListResponse) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tAT\tTYPE\tTRANSITION\tREASON\tACTOR")
	for _, e := range page.Events {
		from, to := detail(e.Details, "from"), detail(e.Details, "to")
		transition := ""
		if from != "" || to != "" {
			transition = from + " > " + to
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", e.ID, stamp(e.CreatedAt), e.EventType, transition, detail(e.Details, "reason"), e.ActorID)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if page.NextCursor != "" {
		_, err := fmt.Fprintf(w, "more: --cursor %s\n", page.NextCursor)
		return err
	}
	return nil
}

func detail(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(v))
}
