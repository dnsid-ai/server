// Package route53 is the registry.DNSProvider that publishes _dnsid TXT
// records into an Amazon Route 53 hosted zone. It is the only package in
// this module that imports the AWS SDK, and it imports only the Route 53
// service client: credentials, region and retries are the caller's
// business, who constructs the client and hands it in.
//
// Each _dnsid record is one TXT resource record set with one value. Publish
// and update are an UPSERT of that set, remove is a DELETE of the set as it
// was found, and whether the agent has a record is decided by listing the
// hosted zone from the owner name first, which is how ErrAlreadyExists and
// ErrNotFound are told apart.
package route53

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"

	"github.com/dnsid-ai/server/registry"
)

// DefaultTTL is the TTL of a published record when Provider.TTL is zero.
const DefaultTTL = 60 * time.Second

// API is the part of the Route 53 client the provider calls. A
// *route53.Client satisfies it; a test supplies a fake.
type API interface {
	ListResourceRecordSets(ctx context.Context, in *route53.ListResourceRecordSetsInput, opts ...func(*route53.Options)) (*route53.ListResourceRecordSetsOutput, error)
	ChangeResourceRecordSets(ctx context.Context, in *route53.ChangeResourceRecordSetsInput, opts ...func(*route53.Options)) (*route53.ChangeResourceRecordSetsOutput, error)
}

// Provider publishes into one hosted zone through one client. Client and
// HostedZoneID are required; TTL defaults to DefaultTTL. A Provider is safe
// for concurrent use as far as the client is, which *route53.Client is.
type Provider struct {
	// Client is the Route 53 client, constructed and configured by the
	// caller.
	Client API
	// HostedZoneID is the ID of the hosted zone the records go into, as
	// Route 53 reports it, with or without the "/hostedzone/" prefix.
	HostedZoneID string
	// TTL is the TTL of published records. Zero means DefaultTTL.
	TTL time.Duration
}

var _ registry.DNSProvider = (*Provider)(nil)

// PublishRecord implements registry.DNSProvider.
func (p *Provider) PublishRecord(ctx context.Context, fqdn, record string) error {
	if err := p.check(ctx); err != nil {
		return err
	}
	owner := ownerName(fqdn)
	if _, found, err := p.lookup(ctx, owner); err != nil {
		return err
	} else if found {
		return fmt.Errorf("route53: record for %s: %w", fqdn, registry.ErrAlreadyExists)
	}
	return p.change(ctx, types.ChangeActionUpsert, p.recordSet(owner, record))
}

// UpdateRecord implements registry.DNSProvider.
func (p *Provider) UpdateRecord(ctx context.Context, fqdn, record string) error {
	if err := p.check(ctx); err != nil {
		return err
	}
	owner := ownerName(fqdn)
	if _, found, err := p.lookup(ctx, owner); err != nil {
		return err
	} else if !found {
		return fmt.Errorf("route53: record for %s: %w", fqdn, registry.ErrNotFound)
	}
	return p.change(ctx, types.ChangeActionUpsert, p.recordSet(owner, record))
}

// RemoveRecord implements registry.DNSProvider. Route 53 deletes a record
// set only when the request repeats it exactly, so the set sent is the one
// the lookup returned, whatever its TTL and values are.
func (p *Provider) RemoveRecord(ctx context.Context, fqdn string) error {
	if err := p.check(ctx); err != nil {
		return err
	}
	existing, found, err := p.lookup(ctx, ownerName(fqdn))
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("route53: record for %s: %w", fqdn, registry.ErrNotFound)
	}
	return p.change(ctx, types.ChangeActionDelete, existing)
}

func (p *Provider) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.Client == nil {
		return errors.New("route53: no client configured")
	}
	if p.HostedZoneID == "" {
		return errors.New("route53: no hosted zone configured")
	}
	return nil
}

// lookup returns the TXT record set at owner, if there is one. Route 53
// lists from a start name in DNS order, so asking for one item from the
// owner name and type returns that set when it exists and the next set in
// the zone when it does not.
func (p *Provider) lookup(ctx context.Context, owner string) (types.ResourceRecordSet, bool, error) {
	out, err := p.Client.ListResourceRecordSets(ctx, &route53.ListResourceRecordSetsInput{
		HostedZoneId:    aws.String(p.HostedZoneID),
		StartRecordName: aws.String(owner),
		StartRecordType: types.RRTypeTxt,
		MaxItems:        aws.Int32(1),
	})
	if err != nil {
		return types.ResourceRecordSet{}, false, fmt.Errorf("route53: listing %s: %w", owner, err)
	}
	for _, set := range out.ResourceRecordSets {
		if set.Type == types.RRTypeTxt && sameName(aws.ToString(set.Name), owner) {
			return set, true, nil
		}
	}
	return types.ResourceRecordSet{}, false, nil
}

func (p *Provider) change(ctx context.Context, action types.ChangeAction, set types.ResourceRecordSet) error {
	_, err := p.Client.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
		HostedZoneId: aws.String(p.HostedZoneID),
		ChangeBatch: &types.ChangeBatch{
			Changes: []types.Change{{
				Action:            action,
				ResourceRecordSet: &set,
			}},
		},
	})
	if err != nil {
		return fmt.Errorf("route53: %s %s: %w", strings.ToLower(string(action)), aws.ToString(set.Name), err)
	}
	return nil
}

func (p *Provider) recordSet(owner, record string) types.ResourceRecordSet {
	ttl := p.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	return types.ResourceRecordSet{
		Name:            aws.String(owner),
		Type:            types.RRTypeTxt,
		TTL:             aws.Int64(int64(ttl / time.Second)),
		ResourceRecords: []types.ResourceRecord{{Value: aws.String(txtValue(record))}},
	}
}

// ownerName is the absolute, lower-case owner name of an agent's record,
// the form Route 53 lists names in.
func ownerName(fqdn string) string {
	return "_dnsid." + strings.ToLower(strings.TrimSuffix(fqdn, ".")) + "."
}

func sameName(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

// txtValue is the record in the form Route 53 takes a TXT value: one or more
// quoted strings of at most 255 bytes each, separated by spaces, with the
// quote and the backslash escaped inside them. A resolver joins the strings
// back into the record.
func txtValue(record string) string {
	var b strings.Builder
	for i := 0; i < len(record); i += 255 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteByte('"')
		for _, c := range []byte(record[i:min(i+255, len(record))]) {
			if c == '"' || c == '\\' {
				b.WriteByte('\\')
			}
			b.WriteByte(c)
		}
		b.WriteByte('"')
	}
	if b.Len() == 0 {
		return `""`
	}
	return b.String()
}
