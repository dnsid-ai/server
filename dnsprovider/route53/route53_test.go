package route53_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"

	r53 "github.com/dnsid-ai/server/dnsprovider/route53"
	"github.com/dnsid-ai/server/dnsprovidertest"
	"github.com/dnsid-ai/server/registry"
)

const zoneID = "Z0123456789EXAMPLE"

func TestProvider(t *testing.T) {
	dnsprovidertest.Run(t, func(*testing.T) registry.DNSProvider {
		return &r53.Provider{Client: &fakeAPI{}, HostedZoneID: zoneID}
	})
}

func TestChangeBatch(t *testing.T) {
	owner := "_dnsid.agent.example.test."
	existing := types.ResourceRecordSet{
		Name:            aws.String(owner),
		Type:            types.RRTypeTxt,
		TTL:             aws.Int64(300),
		ResourceRecords: []types.ResourceRecord{{Value: aws.String(`"v=dnsid1;old"`)}},
	}
	tests := []struct {
		name    string
		before  []types.ResourceRecordSet
		ttl     time.Duration
		call    func(ctx context.Context, p *r53.Provider) error
		wantErr error
		want    *route53.ChangeResourceRecordSetsInput
	}{
		{
			name: "publish upserts with the default TTL",
			call: func(ctx context.Context, p *r53.Provider) error {
				return p.PublishRecord(ctx, "Agent.Example.Test.", "v=dnsid1;new")
			},
			want: changeInput(types.ChangeActionUpsert, owner, 60, `"v=dnsid1;new"`),
		},
		{
			name: "publish with a configured TTL",
			ttl:  5 * time.Minute,
			call: func(ctx context.Context, p *r53.Provider) error {
				return p.PublishRecord(ctx, "agent.example.test", "v=dnsid1;new")
			},
			want: changeInput(types.ChangeActionUpsert, owner, 300, `"v=dnsid1;new"`),
		},
		{
			name:   "publish over an existing record is refused before any change",
			before: []types.ResourceRecordSet{existing},
			call: func(ctx context.Context, p *r53.Provider) error {
				return p.PublishRecord(ctx, "agent.example.test", "v=dnsid1;new")
			},
			wantErr: registry.ErrAlreadyExists,
		},
		{
			name:   "update upserts the new value",
			before: []types.ResourceRecordSet{existing},
			call: func(ctx context.Context, p *r53.Provider) error {
				return p.UpdateRecord(ctx, "agent.example.test", "v=dnsid1;new")
			},
			want: changeInput(types.ChangeActionUpsert, owner, 60, `"v=dnsid1;new"`),
		},
		{
			name: "update without a record is refused before any change",
			call: func(ctx context.Context, p *r53.Provider) error {
				return p.UpdateRecord(ctx, "agent.example.test", "v=dnsid1;new")
			},
			wantErr: registry.ErrNotFound,
		},
		{
			name:   "remove deletes the set as found, not as it would be published",
			before: []types.ResourceRecordSet{existing},
			call: func(ctx context.Context, p *r53.Provider) error {
				return p.RemoveRecord(ctx, "agent.example.test")
			},
			want: changeInput(types.ChangeActionDelete, owner, 300, `"v=dnsid1;old"`),
		},
		{
			name: "a neighbouring record is not the agent's",
			before: []types.ResourceRecordSet{{
				Name:            aws.String("_dnsid.agent.example.test.other."),
				Type:            types.RRTypeTxt,
				TTL:             aws.Int64(60),
				ResourceRecords: []types.ResourceRecord{{Value: aws.String(`"v=dnsid1;other"`)}},
			}},
			call: func(ctx context.Context, p *r53.Provider) error {
				return p.RemoveRecord(ctx, "agent.example.test")
			},
			wantErr: registry.ErrNotFound,
		},
		{
			name: "another type at the owner name is not the record",
			before: []types.ResourceRecordSet{{
				Name:            aws.String(owner),
				Type:            types.RRTypeCname,
				TTL:             aws.Int64(60),
				ResourceRecords: []types.ResourceRecord{{Value: aws.String("elsewhere.example.test.")}},
			}},
			call: func(ctx context.Context, p *r53.Provider) error {
				return p.PublishRecord(ctx, "agent.example.test", "v=dnsid1;new")
			},
			want: changeInput(types.ChangeActionUpsert, owner, 60, `"v=dnsid1;new"`),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &fakeAPI{}
			for _, set := range tt.before {
				api.put(set)
			}
			p := &r53.Provider{Client: api, HostedZoneID: zoneID, TTL: tt.ttl}
			err := tt.call(t.Context(), p)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("got %v, want %v", err, tt.wantErr)
				}
				if len(api.changes) != 0 {
					t.Fatalf("refused call sent %d changes, want none", len(api.changes))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(api.changes) != 1 {
				t.Fatalf("sent %d change requests, want 1", len(api.changes))
			}
			if got := api.changes[0]; !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("change batch\n got %s\nwant %s", describe(got), describe(tt.want))
			}
		})
	}
}

func TestMisconfigured(t *testing.T) {
	tests := []struct {
		name string
		p    *r53.Provider
	}{
		{"no client", &r53.Provider{HostedZoneID: zoneID}},
		{"no hosted zone", &r53.Provider{Client: &fakeAPI{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.p.PublishRecord(t.Context(), "agent.example.test", "v=dnsid1"); err == nil {
				t.Fatal("PublishRecord succeeded on a misconfigured provider")
			}
		})
	}
}

func TestAPIErrorIsReturned(t *testing.T) {
	boom := errors.New("boom")
	api := &fakeAPI{listErr: boom}
	p := &r53.Provider{Client: api, HostedZoneID: zoneID}
	if err := p.PublishRecord(t.Context(), "agent.example.test", "v=dnsid1"); !errors.Is(err, boom) {
		t.Fatalf("got %v, want the client's error", err)
	}
	api.listErr = nil
	api.changeErr = boom
	if err := p.PublishRecord(t.Context(), "agent.example.test", "v=dnsid1"); !errors.Is(err, boom) {
		t.Fatalf("got %v, want the client's error", err)
	}
}

func TestTXTValue(t *testing.T) {
	long := strings.Repeat("a", 255) + strings.Repeat("b", 255) + "c"
	tests := []struct {
		name   string
		record string
		want   string
	}{
		{"short", "v=dnsid1;gi=example.test", `"v=dnsid1;gi=example.test"`},
		{"empty", "", `""`},
		{"quote and backslash escaped", `a"b\c`, `"a\"b\\c"`},
		{"split at 255 bytes", long, `"` + strings.Repeat("a", 255) + `" "` + strings.Repeat("b", 255) + `" "c"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &fakeAPI{}
			p := &r53.Provider{Client: api, HostedZoneID: zoneID}
			if err := p.PublishRecord(t.Context(), "agent.example.test", tt.record); err != nil {
				t.Fatal(err)
			}
			got := aws.ToString(api.changes[0].ChangeBatch.Changes[0].ResourceRecordSet.ResourceRecords[0].Value)
			if got != tt.want {
				t.Fatalf("value\n got %s\nwant %s", got, tt.want)
			}
		})
	}
}

func changeInput(action types.ChangeAction, owner string, ttl int64, value string) *route53.ChangeResourceRecordSetsInput {
	return &route53.ChangeResourceRecordSetsInput{
		HostedZoneId: aws.String(zoneID),
		ChangeBatch: &types.ChangeBatch{
			Changes: []types.Change{{
				Action: action,
				ResourceRecordSet: &types.ResourceRecordSet{
					Name:            aws.String(owner),
					Type:            types.RRTypeTxt,
					TTL:             aws.Int64(ttl),
					ResourceRecords: []types.ResourceRecord{{Value: aws.String(value)}},
				},
			}},
		},
	}
}

func describe(in *route53.ChangeResourceRecordSetsInput) string {
	var b strings.Builder
	b.WriteString("zone=" + aws.ToString(in.HostedZoneId))
	for _, c := range in.ChangeBatch.Changes {
		set := c.ResourceRecordSet
		b.WriteString(" " + string(c.Action) + " " + aws.ToString(set.Name) + " " + string(set.Type) + " ttl=" + strconv.FormatInt(aws.ToInt64(set.TTL), 10))
		for _, rr := range set.ResourceRecords {
			b.WriteString(" " + aws.ToString(rr.Value))
		}
	}
	return b.String()
}

// fakeAPI is a hosted zone in memory with Route 53's listing and change
// semantics. A list starts at the given name and type in order, UPSERT
// replaces a set, CREATE refuses an existing one and DELETE refuses a set
// that does not match exactly. It records every change request sent.
type fakeAPI struct {
	sets      []types.ResourceRecordSet
	changes   []*route53.ChangeResourceRecordSetsInput
	listErr   error
	changeErr error
}

func (f *fakeAPI) ListResourceRecordSets(_ context.Context, in *route53.ListResourceRecordSetsInput, _ ...func(*route53.Options)) (*route53.ListResourceRecordSetsOutput, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	if aws.ToString(in.HostedZoneId) != zoneID {
		return nil, &types.NoSuchHostedZone{Message: in.HostedZoneId}
	}
	start := canonical(aws.ToString(in.StartRecordName))
	var out []types.ResourceRecordSet
	for _, set := range f.sorted() {
		name := aws.ToString(set.Name)
		if name < start || (name == start && in.StartRecordType != "" && string(set.Type) < string(in.StartRecordType)) {
			continue
		}
		out = append(out, set)
	}
	limit := int(aws.ToInt32(in.MaxItems))
	if limit == 0 {
		limit = 100
	}
	truncated := len(out) > limit
	if truncated {
		out = out[:limit]
	}
	return &route53.ListResourceRecordSetsOutput{ResourceRecordSets: out, IsTruncated: truncated, MaxItems: aws.Int32(int32(limit))}, nil
}

func (f *fakeAPI) ChangeResourceRecordSets(_ context.Context, in *route53.ChangeResourceRecordSetsInput, _ ...func(*route53.Options)) (*route53.ChangeResourceRecordSetsOutput, error) {
	if f.changeErr != nil {
		return nil, f.changeErr
	}
	if aws.ToString(in.HostedZoneId) != zoneID {
		return nil, &types.NoSuchHostedZone{Message: in.HostedZoneId}
	}
	f.changes = append(f.changes, in)
	for _, c := range in.ChangeBatch.Changes {
		set := *c.ResourceRecordSet
		set.Name = aws.String(canonical(aws.ToString(set.Name)))
		i := f.index(set)
		switch c.Action {
		case types.ChangeActionUpsert:
			f.put(set)
		case types.ChangeActionCreate:
			if i >= 0 {
				return nil, &types.InvalidChangeBatch{Messages: []string{"record set already exists"}}
			}
			f.put(set)
		case types.ChangeActionDelete:
			if i < 0 || !reflect.DeepEqual(f.sets[i], set) {
				return nil, &types.InvalidChangeBatch{Messages: []string{"record set to delete does not match"}}
			}
			f.sets = slices.Delete(f.sets, i, i+1)
		default:
			return nil, &types.InvalidChangeBatch{Messages: []string{"unknown action " + string(c.Action)}}
		}
	}
	return &route53.ChangeResourceRecordSetsOutput{}, nil
}

func (f *fakeAPI) put(set types.ResourceRecordSet) {
	set.Name = aws.String(canonical(aws.ToString(set.Name)))
	if i := f.index(set); i >= 0 {
		f.sets[i] = set
		return
	}
	f.sets = append(f.sets, set)
}

func (f *fakeAPI) index(set types.ResourceRecordSet) int {
	return slices.IndexFunc(f.sets, func(s types.ResourceRecordSet) bool {
		return aws.ToString(s.Name) == aws.ToString(set.Name) && s.Type == set.Type
	})
}

func (f *fakeAPI) sorted() []types.ResourceRecordSet {
	sets := slices.Clone(f.sets)
	slices.SortFunc(sets, func(a, b types.ResourceRecordSet) int {
		if c := strings.Compare(aws.ToString(a.Name), aws.ToString(b.Name)); c != 0 {
			return c
		}
		return strings.Compare(string(a.Type), string(b.Type))
	})
	return sets
}

// canonical is the form Route 53 lists a name in: lower case with a
// trailing dot.
func canonical(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, ".")) + "."
}
