package conformance_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const eventsTags = "@agent-events,@agent-events-limit,@agent-events-unknown,@agent-events-bad-limit"

// TestAgentEventsPasses checks the passing shape of the four events
// scenarios and that the runner asked for the page it said: the limit as
// a query parameter, and none when the scenario names none.
func TestAgentEventsPasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runCore(t, stub.target(t), "@agent-events")
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "1 scenarios (1 passed)")
	assert.Empty(t, stub.agentEventsQuery, "no limit is sent unless the scenario names one")

	status, out = runCore(t, stub.target(t), "@agent-events-limit")
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Equal(t, "limit=1", stub.agentEventsQuery)

	status, out = runCore(t, stub.target(t), "@agent-events-bad-limit")
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Equal(t, "limit=0", stub.agentEventsQuery)

	status, out = runCore(t, stub.target(t), eventsTags)
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "4 scenarios (4 passed)")

	// A registry that records more at registration, and in another
	// order of fields, still passes: the runner looks for a CREATED
	// event, not for exactly one.
	two := &stubRegistrar{agentEvents: answer{http.StatusOK, `{"events":[` +
		`{"created_at":"2026-10-14T12:00:00Z","event_type":"CREATED","agent_id":"` + stubFQDN + `","id":"a","actor_id":null,"details":{"by":"api"}},` +
		`{"id":"b","agent_id":"` + stubFQDN + `","event_type":"PROVISIONING","created_at":"2026-10-14T12:00:00Z"}],"next_cursor":null}`}}
	status, out = runCore(t, two.target(t), "@agent-events")
	require.Equalf(t, 0, status, "report:\n%s", out)
}

// TestAgentEventsFails gives the registry one wrong answer at a time and
// checks the run fails with a detail naming the fault, while the
// scenarios that do not read that answer still pass. The limit scenario
// reads the events answer too unless the stub is given one for it, so a
// wrong events answer fails both.
func TestAgentEventsFails(t *testing.T) {
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	one := func(fields string) string {
		return `{"events":[{` + fields + `}]}`
	}
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
		passed int
	}{
		"wrong status":     {stubRegistrar{agentEvents: answer{http.StatusAccepted, createdEvents}}, "HTTP 202 with no error code in the body, want 200", 2},
		"not found":        {stubRegistrar{agentEvents: answer{http.StatusNotFound, notFound}}, "HTTP 404 not_found", 2},
		"not json":         {stubRegistrar{agentEvents: answer{http.StatusOK, `events`}}, "not the expected JSON", 2},
		"no events":        {stubRegistrar{agentEvents: answer{http.StatusOK, `{"items":[]}`}}, "returned no events list", 2},
		"events not list":  {stubRegistrar{agentEvents: answer{http.StatusOK, `{"events":{}}`}}, "events that is not a list", 2},
		"event not object": {stubRegistrar{agentEvents: answer{http.StatusOK, `{"events":["CREATED"]}`}}, "event 0 that is not an object", 2},
		"no id":            {stubRegistrar{agentEvents: answer{http.StatusOK, one(`"agent_id":"` + stubFQDN + `","event_type":"CREATED","created_at":"2026-10-14T12:00:00Z"`)}}, "event 0 with no id", 2},
		"no agent_id":      {stubRegistrar{agentEvents: answer{http.StatusOK, one(`"id":"1","event_type":"CREATED","created_at":"2026-10-14T12:00:00Z"`)}}, "event 1 with no agent_id", 2},
		"other agent_id":   {stubRegistrar{agentEvents: answer{http.StatusOK, replace(createdEvents, stubFQDN, "other."+stubZone)}}, `agent_id "other.` + stubZone + `", want "` + stubFQDN + `" as registered`, 2},
		"no event_type":    {stubRegistrar{agentEvents: answer{http.StatusOK, one(`"id":"1","agent_id":"` + stubFQDN + `","created_at":"2026-10-14T12:00:00Z"`)}}, "event 1 with no event_type", 2},
		"no created_at":    {stubRegistrar{agentEvents: answer{http.StatusOK, one(`"id":"1","agent_id":"` + stubFQDN + `","event_type":"CREATED"`)}}, `created_at "", which is not an RFC 3339 time`, 2},
		"created_at not a time": {stubRegistrar{agentEvents: answer{http.StatusOK, replace(createdEvents, "2026-10-14T12:00:00Z", "yesterday")}},
			`created_at "yesterday", which is not an RFC 3339 time`, 2},
		"created_at in the future": {stubRegistrar{agentEvents: answer{http.StatusOK, replace(createdEvents, "2026-10-14T12:00:00Z", future)}},
			"created_at " + future + ", which is in the future", 2},
		"no CREATED": {stubRegistrar{agentEvents: answer{http.StatusOK, replace(createdEvents, "CREATED", "PROVISIONING")}}, "1 events and none of type CREATED", 3},
		"empty list": {stubRegistrar{agentEvents: answer{http.StatusOK, `{"events":[]}`}}, "0 events and none of type CREATED", 2},
		"out of order": {stubRegistrar{agentEvents: answer{http.StatusOK, `{"events":[` +
			`{"id":"2","agent_id":"` + stubFQDN + `","event_type":"CREATED","created_at":"2026-10-14T12:01:00Z"},` +
			`{"id":"1","agent_id":"` + stubFQDN + `","event_type":"PROVISIONING","created_at":"2026-10-14T12:00:00Z"}]}`}},
			"event 2 before event 1, want oldest first", 2},
		"limit answers two": {stubRegistrar{agentEventsLimited: answer{http.StatusOK, `{"events":[` +
			`{"id":"1","agent_id":"` + stubFQDN + `","event_type":"CREATED","created_at":"2026-10-14T12:00:00Z"},` +
			`{"id":"2","agent_id":"` + stubFQDN + `","event_type":"PROVISIONING","created_at":"2026-10-14T12:00:00Z"}]}`}},
			"2 events, want exactly 1", 3},
		"limit answers none": {stubRegistrar{agentEventsLimited: answer{http.StatusOK, `{"events":[]}`}}, "0 events, want exactly 1", 3},
		"limit ignored":      {stubRegistrar{agentEventsLimited: answer{http.StatusBadRequest, badRequest}}, "HTTP 400 bad_request", 3},
		"unknown found":      {stubRegistrar{unknown: answer{http.StatusOK, createdEvents}}, "HTTP 200", 3},
		"unknown other code": {stubRegistrar{unknown: answer{http.StatusNotFound, `{"error":"gone","message":"no"}`}}, `code "gone"`, 3},
		"unknown not json":   {stubRegistrar{unknown: answer{http.StatusNotFound, `missing`}}, "not the expected JSON", 3},
		"zero limit served":  {stubRegistrar{agentEventsBadLimit: answer{http.StatusOK, createdEvents}}, "HTTP 200, want 400", 3},
		"zero limit no code": {stubRegistrar{agentEventsBadLimit: answer{http.StatusBadRequest, `{}`}}, "returned no error code", 3},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, tc.stub.target(t), eventsTags)
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, tally(4, tc.passed))
		})
	}
}
