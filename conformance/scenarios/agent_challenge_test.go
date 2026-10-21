package scenarios_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

func runAgentChallenge(t *testing.T, target conformance.Target) conformance.Result {
	t.Helper()
	r, err := conformance.Run(t.Context(), conformance.Options{
		Target:    target,
		Suites:    []conformance.Suite{conformance.SuiteCore},
		Scenarios: only(t, "agent-challenge"),
	})
	require.NoError(t, err)
	require.Len(t, r.Suites[0].Scenarios, 1)
	return r.Suites[0].Scenarios[0]
}

// TestAgentChallengePasses checks the passing shape against the faithful
// stub: every step in order, and the stub saw the right answer, since it
// verified the signature with the key the registration carried.
func TestAgentChallengePasses(t *testing.T) {
	stub := &stubRegistrar{}
	res := runAgentChallenge(t, stub.target(t))
	require.Equalf(t, conformance.Pass, res.Status, "steps: %+v", res.Steps)
	var names []string
	for _, st := range res.Steps {
		names = append(names, st.Name)
	}
	assert.Equal(t, []string{"register", "answer-wrong-nonce", "answer-without-nonce", "answer-wrong-key", "still-provisioning",
		"answer", "status-active", "replay", "challenge-unknown"}, names)
	assert.True(t, res.Required(), "agent-challenge is not tagged required")
	assert.True(t, stub.answered, "the stub never accepted the answer")
}

// TestAgentChallengeFails gives the stub one wrong behaviour at a time and
// checks the scenario fails at the step that tests it, with a detail
// naming the fault.
func TestAgentChallengeFails(t *testing.T) {
	// A stub that decides the way the faithful one does, except where the
	// case says otherwise.
	faithful := func(tweak func(s *stubRegistrar, fqdn string, req challengeRequest, got answer) answer) func(*stubRegistrar, string, challengeRequest) answer {
		return func(s *stubRegistrar, fqdn string, req challengeRequest) answer {
			return tweak(s, fqdn, req, s.answerChallenge(fqdn, req))
		}
	}
	accepted := answer{http.StatusAccepted, ""}
	// acceptWhen accepts the answer the faithful stub refused with code.
	acceptWhen := func(code string) func(*stubRegistrar, string, challengeRequest) answer {
		return faithful(func(_ *stubRegistrar, _ string, _ challengeRequest, got answer) answer {
			if strings.Contains(got.body, `"`+code+`"`) {
				return accepted
			}
			return got
		})
	}
	// codeWhen replaces the code of the refusal the faithful stub gave.
	codeWhen := func(code, instead string, status int) func(*stubRegistrar, string, challengeRequest) answer {
		return faithful(func(_ *stubRegistrar, _ string, _ challengeRequest, got answer) answer {
			if strings.Contains(got.body, `"`+code+`"`) {
				return answer{status, strings.Replace(got.body, code, instead, 1)}
			}
			return got
		})
	}

	cases := map[string]struct {
		stub   stubRegistrar
		step   string
		detail string
	}{
		"register refused":         {stubRegistrar{create: answer{http.StatusBadRequest, `{"error":"invalid_public_key","message":"no"}`}}, "register", "invalid_public_key"},
		"status without challenge": {stubRegistrar{status: answer{http.StatusOK, replace(provisioning(tenMinutes()), `"challenge":"nonce",`, ``)}}, "register", "no challenge"},

		"wrong nonce accepted":   {stubRegistrar{challenge: acceptWhen("nonce_mismatch")}, "answer-wrong-nonce", "HTTP 202"},
		"wrong nonce other code": {stubRegistrar{challenge: codeWhen("nonce_mismatch", "bad_nonce", http.StatusBadRequest)}, "answer-wrong-nonce", `code "bad_nonce"`},
		"wrong nonce as 404":     {stubRegistrar{challenge: codeWhen("nonce_mismatch", "not_found", http.StatusNotFound)}, "answer-wrong-nonce", "HTTP 404"},
		"wrong nonce no body":    {stubRegistrar{challenge: codeWhen("nonce_mismatch", "", http.StatusBadRequest)}, "answer-wrong-nonce", "no error code"},

		"missing nonce accepted": {stubRegistrar{challenge: acceptWhen("bad_request")}, "answer-without-nonce", "HTTP 202"},
		"missing nonce as 403":   {stubRegistrar{challenge: codeWhen("bad_request", "bad_request", http.StatusForbidden)}, "answer-without-nonce", "HTTP 403"},

		"wrong key accepted":   {stubRegistrar{challenge: acceptWhen("invalid_signature")}, "answer-wrong-key", "HTTP 202"},
		"wrong key as 400":     {stubRegistrar{challenge: codeWhen("invalid_signature", "invalid_signature", http.StatusBadRequest)}, "answer-wrong-key", "HTTP 400"},
		"wrong key other code": {stubRegistrar{challenge: codeWhen("invalid_signature", "bad_signature", http.StatusForbidden)}, "answer-wrong-key", `code "bad_signature"`},

		"refusal moved the agent": {stubRegistrar{challenge: faithful(func(s *stubRegistrar, _ string, _ challengeRequest, got answer) answer {
			if got.status == http.StatusForbidden {
				s.answered = true // the wrong key activated the agent
			}
			return got
		})}, "still-provisioning", `status "READY"`},
		"refusal changed the challenge": {stubRegistrar{challenge: faithful(func(s *stubRegistrar, _ string, _ challengeRequest, got answer) answer {
			s.status = answer{http.StatusOK, replace(provisioning(tenMinutes()), `"challenge":"nonce"`, `"challenge":"reissued"`)}
			return got
		})}, "still-provisioning", "must not change the challenge"},

		"right answer refused": {stubRegistrar{challenge: faithful(func(_ *stubRegistrar, _ string, _ challengeRequest, got answer) answer {
			if got.status == http.StatusAccepted {
				return answer{http.StatusForbidden, invalidSignature}
			}
			return got
		})}, "answer", "HTTP 403 invalid_signature"},
		"right answer 200": {stubRegistrar{challenge: faithful(func(_ *stubRegistrar, _ string, _ challengeRequest, got answer) answer {
			if got.status == http.StatusAccepted {
				return answer{http.StatusOK, ""}
			}
			return got
		})}, "answer", "HTTP 200"},

		"still VERIFICATION after answer": {stubRegistrar{active: answer{http.StatusOK, provisioning(tenMinutes())}}, "status-active", `status "VERIFICATION"`},
		"READY but not ACTIVE":            {stubRegistrar{active: answer{http.StatusOK, replace(active, `"state":"ACTIVE"`, `"state":"VERIFYING"`)}}, "status-active", `state "VERIFYING"`},
		"active without protocolStatus":   {stubRegistrar{active: answer{http.StatusOK, replace(active, `"protocolStatus":{"state":"ACTIVE","lastTransitionAt":"2026-10-14T12:01:00Z"},`, ``)}}, "status-active", "no protocolStatus"},
		"active with challenge":           {stubRegistrar{active: answer{http.StatusOK, replace(active, `"status":"READY",`, `"status":"READY","challenge":"nonce",`)}}, "status-active", "still reports a challenge"},
		"active with expiry":              {stubRegistrar{active: answer{http.StatusOK, replace(active, `"status":"READY",`, `"status":"READY","challenge_expires_at":"2026-10-14T12:15:00Z",`)}}, "status-active", "still reports challenge_expires_at"},
		"active other id":                 {stubRegistrar{active: answer{http.StatusOK, replace(active, `"id":"`+stubFQDN+`"`, `"id":"other"`)}}, "status-active", `id "other"`},
		"active not found":                {stubRegistrar{active: answer{http.StatusNotFound, notFound}}, "status-active", "HTTP 404 not_found"},
		"active not json":                 {stubRegistrar{active: answer{http.StatusOK, `active`}}, "status-active", "not the expected JSON"},

		"replay accepted":   {stubRegistrar{challenge: acceptWhen("wrong_state")}, "replay", "HTTP 202"},
		"replay as 400":     {stubRegistrar{challenge: codeWhen("wrong_state", "nonce_mismatch", http.StatusBadRequest)}, "replay", "HTTP 400"},
		"replay other code": {stubRegistrar{challenge: codeWhen("wrong_state", "conflict", http.StatusConflict)}, "replay", `code "conflict"`},

		"unknown accepted":   {stubRegistrar{challenge: acceptWhen("not_found")}, "challenge-unknown", "HTTP 202"},
		"unknown other code": {stubRegistrar{challenge: codeWhen("not_found", "gone", http.StatusNotFound)}, "challenge-unknown", `code "gone"`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			res := runAgentChallenge(t, tc.stub.target(t))
			require.Equalf(t, conformance.Fail, res.Status, "steps: %+v", res.Steps)
			last := res.Steps[len(res.Steps)-1]
			assert.Equal(t, tc.step, last.Name)
			assert.Equal(t, conformance.Fail, last.Status)
			assert.Contains(t, last.Detail, tc.detail)
		})
	}
}

// TestAgentChallengePrecondition checks that a registry refusing the
// registration with self_managed_disabled is PRECONDITION, not FAIL: the
// challenge cannot be reached without an agent.
func TestAgentChallengePrecondition(t *testing.T) {
	stub := &stubRegistrar{create: answer{http.StatusForbidden, `{"error":"self_managed_disabled","message":"managed agents only"}`}}
	res := runAgentChallenge(t, stub.target(t))
	assert.Equal(t, conformance.Precondition, res.Status)
	assert.Equal(t, "self_managed_disabled", res.PreconditionCode)
}

func TestAgentChallengeUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	res := runAgentChallenge(t, conformance.Target{BaseURL: url})
	assert.Equal(t, conformance.Precondition, res.Status)
	assert.Equal(t, conformance.CodeTargetUnreachable, res.PreconditionCode)
}
