// Copyright 2026 Coraza Rust Contributors
// SPDX-License-Identifier: Apache-2.0

package bench

import "testing"

const smokeDirectives = `
SecRuleEngine On
SecRule REQUEST_URI "@contains /smoke-deny" "id:900001,phase:1,deny,status:403,log"
`

func smokeRequest(uri string) Request {
	return Request{
		ClientIP:         "127.0.0.1",
		ClientPort:       12345,
		ServerIP:         "127.0.0.1",
		ServerPort:       8080,
		Method:           "GET",
		URI:              uri,
		HTTPVersion:      "HTTP/1.1",
		RequestHeaders:   [][2]string{{"Host", "example.test"}},
		ResponseCode:     200,
		ResponseProtocol: "HTTP/1.1",
		ResponseHeaders:  [][2]string{{"Content-Type", "text/html"}},
	}
}

// newSmokeEngine compiles directives and releases the engine when the test
// ends.
func newSmokeEngine(t *testing.T, directives string) *Engine {
	t.Helper()
	engine, err := New(directives)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Error(err)
		}
	})
	return engine
}

// runSmoke drives one request through RunCase on the compiled policy.
func runSmoke(t *testing.T, engine *Engine, request Request) Outcome {
	t.Helper()
	outcome, err := RunCase(&PreparedCase{ID: "smoke", engine: engine, request: request})
	if err != nil {
		t.Fatal(err)
	}
	return outcome
}

func TestLifecycleSmoke(t *testing.T) {
	engine := newSmokeEngine(t, smokeDirectives)

	if allowed := runSmoke(t, engine, smokeRequest("/smoke-allow")); allowed.Interruption != nil {
		t.Fatalf("benign request was interrupted: %+v", allowed.Interruption)
	}

	denied := runSmoke(t, engine, smokeRequest("/smoke-deny"))
	if it := denied.Interruption; it == nil || it.Status != 403 || it.Action != "deny" {
		t.Fatalf("denied request interruption = %+v, want 403 deny", it)
	}
	if len(denied.Matches) != 1 || denied.Matches[0].RuleID != 900001 {
		t.Fatalf("matches = %+v, want one match of rule 900001", denied.Matches)
	}

	// Reusing the compiled policy proves compilation is outside the unit of work.
	if again := runSmoke(t, engine, smokeRequest("/smoke-allow")); again.Interruption != nil {
		t.Fatalf("second benign request was interrupted: %+v", again.Interruption)
	}
}

const serverNameDirectives = `
SecRuleEngine On
SecRule SERVER_NAME "@streq example.test" "id:900002,phase:1,deny,status:403"
`

func TestServerNameFromHost(t *testing.T) {
	engine := newSmokeEngine(t, serverNameDirectives)

	withHost := runSmoke(t, engine, smokeRequest("/anything"))
	if it := withHost.Interruption; it == nil || it.Status != 403 {
		t.Fatalf("request with Host was not denied: %+v", it)
	}

	withoutHost := smokeRequest("/anything")
	withoutHost.RequestHeaders = nil
	if allowed := runSmoke(t, engine, withoutHost); allowed.Interruption != nil {
		t.Fatalf("request without Host was interrupted: %+v", allowed.Interruption)
	}
}

const loggingDirectives = `
SecRuleEngine On
SecRule REQUEST_URI "@contains /deny" "id:900001,phase:1,deny,status:403,log"
SecRule REQUEST_METHOD "@streq GET" "id:900003,phase:5,pass,nolog"
`

func TestLoggingPhaseMatchesAreIncluded(t *testing.T) {
	engine := newSmokeEngine(t, loggingDirectives)

	allowed := runSmoke(t, engine, smokeRequest("/allow"))
	if allowed.Interruption != nil {
		t.Fatalf("benign request was interrupted: %+v", allowed.Interruption)
	}
	if !containsRule(allowed.Matches, 900003) {
		t.Fatalf("allowed matches = %+v, want phase-5 rule 900003", allowed.Matches)
	}

	denied := runSmoke(t, engine, smokeRequest("/deny"))
	if denied.Interruption == nil {
		t.Fatal("denied request was not interrupted")
	}
	for _, id := range []int64{900001, 900003} {
		if !containsRule(denied.Matches, id) {
			t.Fatalf("denied matches = %+v, want rule %d", denied.Matches, id)
		}
	}
}

func containsRule(matches []OutcomeMatch, want int64) bool {
	for _, match := range matches {
		if match.RuleID == want {
			return true
		}
	}
	return false
}
