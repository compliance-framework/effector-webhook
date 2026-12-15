package internal

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestDescribe(t *testing.T) {
	m, err := New().Describe(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "webhook", m.GetName())
	require.Len(t, m.GetCapabilities(), 1)
	c := m.GetCapabilities()[0]
	assert.Equal(t, "dispatch", c.GetEffect())
	assert.Equal(t, "resolve", c.GetDefaultOnClear())
	assert.Equal(t, []string{"state", "event"}, c.GetRuleKinds())
	assert.False(t, c.GetSupportsExceptions())
	assert.Empty(t, c.GetParamsSchema())
	require.Len(t, c.GetTargetSchemes(), 1)
	s := c.GetTargetSchemes()[0]
	assert.Equal(t, "webhook-endpoint", s.GetName())
	assert.Equal(t, `^[a-z0-9][a-z0-9-]{0,62}$`, s.GetValuePattern())
	assert.False(t, s.GetSupportsListing())
	for _, schema := range [][]byte{m.GetPluginConfigSchema(), c.GetActionConfigSchema()} {
		assert.True(t, json.Valid(schema), string(schema))
	}
	assert.Contains(t, string(c.GetActionConfigSchema()), `"pattern": "`+endpointPattern+`"`, "the schema and the parser use the same endpoint pattern")
}

func TestConfigureRejectsBadConfig(t *testing.T) {
	cfg, err := structpb.NewStruct(map[string]any{"timeout": "never"})
	require.NoError(t, err)
	_, err = New().Configure(context.Background(), &proto.ConfigureRequest{Config: cfg}, nil)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestValidateAction(t *testing.T) {
	p := New()
	good, err := structpb.NewStruct(actionConfig("http://inbox:8080/hooks/inbox", nil))
	require.NoError(t, err)
	v, err := p.ValidateAction(context.Background(), &proto.ValidateActionRequest{Action: "post", Effect: "dispatch", Config: good})
	require.NoError(t, err)
	assert.Empty(t, v.GetErrors())

	v, err = p.ValidateAction(context.Background(), &proto.ValidateActionRequest{Action: "post", Effect: "notify", Config: good})
	require.NoError(t, err)
	assert.Equal(t, []string{`effect: "notify" is not supported (only "dispatch")`}, v.GetErrors())

	v, err = p.ValidateAction(context.Background(), &proto.ValidateActionRequest{Action: "post", Effect: "dispatch"})
	require.NoError(t, err)
	assert.Equal(t, []string{"endpoints: is required"}, v.GetErrors())
}

func TestApplyDeliversSignedPayload(t *testing.T) {
	r := newReceiver(t)
	r.queue(http.StatusCreated, "Location", "https://inbox.example/m/42")
	p, _ := newTestPlugin(t, map[string]any{})

	res, err := p.Apply(context.Background(), request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"))
	require.NoError(t, err)
	assert.Equal(t, effector.StatusApplied, res.GetStatus(), res.GetMessage())
	assert.Equal(t, "delivered to inbox (HTTP 201)", res.GetMessage())
	require.Len(t, res.GetLinks(), 1)
	assert.Equal(t, &proto.Link{Rel: "receipt", Href: "https://inbox.example/m/42", Title: "Open in inbox"}, res.GetLinks()[0])

	reqs := r.requests()
	require.Len(t, reqs, 1)
	got := reqs[0]
	assert.True(t, got.verified, "signature verifies with the endpoint secret")
	assert.Equal(t, webhookID("eff_7f3c", 3, TypeApply), got.header.Get("webhook-id"))
	assert.Equal(t, "1797242400", got.header.Get("webhook-timestamp"))
	assert.Equal(t, "application/json", got.header.Get("Content-Type"))
	assert.Equal(t, "ccf-effector-webhook/dev", got.header.Get("User-Agent"))
	body := r.body(t, 0)
	assert.Equal(t, "effect.apply", body["type"])
	assert.Equal(t, "post-to-inbox", body["data"].(map[string]any)["effector-action"])

	assert.Equal(t, map[string]any{"last": map[string]any{
		"webhook-id":  webhookID("eff_7f3c", 3, TypeApply),
		"type":        "effect.apply",
		"generation":  float64(3),
		"http-status": float64(201),
		"at":          "2026-12-14T10:00:00Z",
	}}, res.GetRefs().AsMap())
}

// Every transition produces exactly one POST; the call decides the type.
func TestEveryTransitionSendsOnePost(t *testing.T) {
	for _, tc := range []struct {
		transition, state string
		clear             bool
	}{
		{"activated", "active", false},
		{"updated", "active", false},
		{"repeated", "active", false},
		{"finished", "finished", false},
		{"redelivered", "active", false},
		{"occurred", "occurred", false},
		{"cleared", "inactive", true},
		{"disabled", "inactive", true},
		{"removed", "inactive", true},
	} {
		t.Run(tc.transition, func(t *testing.T) {
			r := newReceiver(t)
			p, _ := newTestPlugin(t, map[string]any{})
			req := request(t, effectDoc(map[string]any{"transition": tc.transition, "state": tc.state}), actionConfig(r.url(), nil), "resolve")
			call, want := p.Apply, TypeApply
			if tc.clear {
				call, want = p.Clear, TypeClear
			}
			res, err := call(context.Background(), req)
			require.NoError(t, err)
			assert.Equal(t, effector.StatusApplied, res.GetStatus(), res.GetMessage())
			require.Len(t, r.requests(), 1)
			body := r.body(t, 0)
			assert.Equal(t, want, body["type"])
			assert.Equal(t, tc.transition, body["data"].(map[string]any)["effect"].(map[string]any)["transition"])
			assert.Equal(t, webhookID("eff_7f3c", 3, want), r.requests()[0].header.Get("webhook-id"))
		})
	}
}

func TestClearFollowsOnClear(t *testing.T) {
	doc := effectDoc(map[string]any{"transition": "cleared", "state": "inactive"})
	for _, onClear := range []string{"resolve", "revert", ""} {
		t.Run("on_clear "+onClear, func(t *testing.T) {
			r := newReceiver(t)
			p, _ := newTestPlugin(t, map[string]any{})
			res, err := p.Clear(context.Background(), request(t, doc, actionConfig(r.url(), nil), onClear))
			require.NoError(t, err)
			assert.Equal(t, effector.StatusApplied, res.GetStatus())
			require.Len(t, r.requests(), 1)
			want := onClear
			if want == "" {
				want = "resolve"
			}
			assert.Equal(t, want, r.body(t, 0)["data"].(map[string]any)["on-clear"])
		})
	}

	t.Run("on_clear none", func(t *testing.T) {
		r := newReceiver(t)
		p, _ := newTestPlugin(t, map[string]any{})
		res, err := p.Clear(context.Background(), request(t, doc, actionConfig(r.url(), nil), "none"))
		require.NoError(t, err)
		assert.Equal(t, &proto.Result{Status: effector.StatusApplied, Message: "on_clear none: not sent"}, res)
		assert.Empty(t, r.requests())
	})

	t.Run("on_clear none still sends apply", func(t *testing.T) {
		r := newReceiver(t)
		p, _ := newTestPlugin(t, map[string]any{})
		res, err := p.Apply(context.Background(), request(t, effectDoc(nil), actionConfig(r.url(), nil), "none"))
		require.NoError(t, err)
		assert.Equal(t, effector.StatusApplied, res.GetStatus())
		require.Len(t, r.requests(), 1)
		assert.Equal(t, "none", r.body(t, 0)["data"].(map[string]any)["on-clear"])
	})
}

func TestStatusCodesAndRetries(t *testing.T) {
	for _, tc := range []struct {
		name     string
		statuses []int
		want     string
		message  string
		attempts int
		waits    []time.Duration
	}{
		{"200", []int{200}, effector.StatusApplied, "delivered to inbox (HTTP 200)", 1, nil},
		{"204", []int{204}, effector.StatusApplied, "delivered to inbox (HTTP 204)", 1, nil},
		{"400 not retried", []int{400}, effector.StatusFailed, "HTTP 400 from inbox after 1 attempt(s)", 1, nil},
		{"401 not retried", []int{401}, effector.StatusFailed, "HTTP 401 from inbox after 1 attempt(s)", 1, nil},
		{"404 not retried", []int{404}, effector.StatusFailed, "HTTP 404 from inbox after 1 attempt(s)", 1, nil},
		{"302 not followed", []int{302}, effector.StatusFailed, "HTTP 302 from inbox after 1 attempt(s) (redirects are not followed)", 1, nil},
		{"500 then 200", []int{500, 200}, effector.StatusApplied, "delivered to inbox (HTTP 200)", 2, []time.Duration{time.Second}},
		{"408 then 425 then 200", []int{408, 425, 200}, effector.StatusApplied, "delivered to inbox (HTTP 200)", 3, []time.Duration{time.Second, 2 * time.Second}},
		{"429 three times", []int{429, 429, 429}, effector.StatusFailed, "HTTP 429 from inbox after 3 attempt(s)", 3, []time.Duration{time.Second, 2 * time.Second}},
		{"502 503 504", []int{502, 503, 504}, effector.StatusFailed, "HTTP 504 from inbox after 3 attempt(s)", 3, []time.Duration{time.Second, 2 * time.Second}},
		{"503 then 400", []int{503, 400}, effector.StatusFailed, "HTTP 400 from inbox after 2 attempt(s)", 2, []time.Duration{time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newReceiver(t)
			for _, s := range tc.statuses {
				if s == 302 {
					r.queue(s, "Location", r.srv.URL+"/elsewhere")
					continue
				}
				r.queue(s)
			}
			p, sl := newTestPlugin(t, map[string]any{})
			res, err := p.Apply(context.Background(), request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"))
			require.NoError(t, err)
			assert.Equal(t, tc.want, res.GetStatus())
			assert.Equal(t, tc.message, res.GetMessage())
			reqs := r.requests()
			require.Len(t, reqs, tc.attempts, "the redirect target is never requested")
			assert.Equal(t, tc.waits, sl.waits())
			for _, q := range reqs {
				assert.True(t, q.verified)
				assert.Equal(t, reqs[0].header.Get("webhook-id"), q.header.Get("webhook-id"), "the id stays the same across attempts")
			}
			assert.EqualValues(t, tc.statuses[len(tc.statuses)-1], res.GetRefs().AsMap()["last"].(map[string]any)["http-status"])
		})
	}
}

func TestMaxAttemptsConfig(t *testing.T) {
	r := newReceiver(t)
	for range 5 {
		r.queue(500)
	}
	p, sl := newTestPlugin(t, map[string]any{"max_attempts": "1"})
	res, _ := p.Apply(context.Background(), request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"))
	assert.Equal(t, "HTTP 500 from inbox after 1 attempt(s)", res.GetMessage())
	assert.Len(t, r.requests(), 1)
	assert.Empty(t, sl.waits())
}

func TestRetryAfter(t *testing.T) {
	t.Run("seconds within the deadline", func(t *testing.T) {
		r := newReceiver(t)
		r.queue(503, "Retry-After", "5")
		p, sl := newTestPlugin(t, map[string]any{})
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		res, _ := p.Apply(ctx, request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"))
		assert.Equal(t, effector.StatusApplied, res.GetStatus())
		assert.Equal(t, []time.Duration{5 * time.Second}, sl.waits())
	})

	t.Run("beyond the deadline stops", func(t *testing.T) {
		r := newReceiver(t)
		r.queue(429, "Retry-After", "120")
		p, sl := newTestPlugin(t, map[string]any{})
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		res, _ := p.Apply(ctx, request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"))
		assert.Equal(t, effector.StatusFailed, res.GetStatus())
		assert.Equal(t, "HTTP 429 from inbox after 1 attempt(s); no time left before the call's deadline to retry after 2m0s", res.GetMessage())
		assert.Empty(t, sl.waits())
		assert.Len(t, r.requests(), 1)
	})

	t.Run("capped without a deadline", func(t *testing.T) {
		r := newReceiver(t)
		r.queue(503, "Retry-After", "3600")
		p, sl := newTestPlugin(t, map[string]any{})
		_, _ = p.Apply(context.Background(), request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"))
		assert.Equal(t, []time.Duration{time.Minute}, sl.waits())
	})

	t.Run("http date", func(t *testing.T) {
		d, ok := parseRetryAfter(fixedNow.Add(7*time.Second).Format(http.TimeFormat), fixedNow)
		assert.True(t, ok)
		assert.Equal(t, 7*time.Second, d)
		d, ok = parseRetryAfter(fixedNow.Add(-time.Hour).Format(http.TimeFormat), fixedNow)
		assert.True(t, ok)
		assert.Zero(t, d)
		_, ok = parseRetryAfter("later", fixedNow)
		assert.False(t, ok)
	})
}

func TestBackoffBoundedByDeadline(t *testing.T) {
	r := newReceiver(t)
	r.queue(500)
	r.queue(500)
	p, sl := newTestPlugin(t, map[string]any{})
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	res, _ := p.Apply(ctx, request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"))
	assert.Equal(t, effector.StatusFailed, res.GetStatus())
	assert.Equal(t, "HTTP 500 from inbox after 1 attempt(s); no time left before the call's deadline to retry after 1s", res.GetMessage())
	assert.Empty(t, sl.waits())
}

func TestConnectionErrorsAreRetried(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close()) // nothing listens there now

	p, sl := newTestPlugin(t, map[string]any{})
	url := "http://" + addr + "/hooks?token=fake-token-123"
	res, _ := p.Apply(context.Background(), request(t, effectDoc(nil), actionConfig(url, nil), "resolve"))
	assert.Equal(t, effector.StatusFailed, res.GetStatus())
	assert.True(t, strings.HasPrefix(res.GetMessage(), "POST to inbox failed after 3 attempt(s): "), res.GetMessage())
	assert.NotContains(t, res.GetMessage(), "fake-token-123", "the URL is not repeated")
	assert.Equal(t, []time.Duration{time.Second, 2 * time.Second}, sl.waits())
	assert.EqualValues(t, 0, res.GetRefs().AsMap()["last"].(map[string]any)["http-status"])
}

func TestAttemptTimeoutIsRetried(t *testing.T) {
	r := newReceiver(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) }) // before the server's Close, which waits for handlers
	r.queueFunc(func(http.ResponseWriter) {
		select { // outlive the 100ms attempt timeout
		case <-release:
		case <-time.After(5 * time.Second):
		}
	})
	r.queue(http.StatusAccepted)
	p, sl := newTestPlugin(t, map[string]any{"timeout": "100ms"})
	res, _ := p.Apply(context.Background(), request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"))
	assert.Equal(t, effector.StatusApplied, res.GetStatus(), res.GetMessage())
	assert.Equal(t, "delivered to inbox (HTTP 202)", res.GetMessage())
	assert.Equal(t, []time.Duration{time.Second}, sl.waits())
}

func TestTimeoutMessages(t *testing.T) {
	r := newReceiver(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	hang := func(http.ResponseWriter) {
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
	}

	t.Run("every attempt times out", func(t *testing.T) {
		r.queueFunc(hang)
		r.queueFunc(hang)
		p, _ := newTestPlugin(t, map[string]any{"timeout": "50ms", "max_attempts": "2"})
		res, _ := p.Apply(context.Background(), request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"))
		assert.Equal(t, failed("POST to inbox failed after 2 attempt(s): no response within 50ms"), &proto.Result{Status: res.GetStatus(), Message: res.GetMessage()})
	})

	t.Run("the call's deadline passes", func(t *testing.T) {
		r.queueFunc(hang)
		p, sl := newTestPlugin(t, map[string]any{})
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		res, _ := p.Apply(ctx, request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"))
		assert.Equal(t, failed("POST to inbox failed after 1 attempt(s): the call's deadline passed"), &proto.Result{Status: res.GetStatus(), Message: res.GetMessage()})
		assert.Empty(t, sl.waits(), "no retry once the call's context is done")
	})

	t.Run("the call is cancelled", func(t *testing.T) {
		r.queueFunc(hang)
		p, _ := newTestPlugin(t, map[string]any{})
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(50*time.Millisecond, cancel)
		res, _ := p.Apply(ctx, request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"))
		assert.Equal(t, "POST to inbox failed after 1 attempt(s): the call was cancelled", res.GetMessage())
	})
}

func TestReceiptLink(t *testing.T) {
	for _, tc := range []struct {
		location, want string
	}{
		{"", ""},
		{"https://inbox.example/m/1", "https://inbox.example/m/1"},
		{"http://inbox.example/m/1", ""},
		{"/m/1", ""}, // resolved against the http endpoint: not https
		{"javascript:alert(1)", ""},
	} {
		r := newReceiver(t)
		if tc.location != "" {
			r.queue(201, "Location", tc.location)
		}
		p, _ := newTestPlugin(t, map[string]any{})
		res, _ := p.Apply(context.Background(), request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"))
		if tc.want == "" {
			assert.Empty(t, res.GetLinks(), tc.location)
			continue
		}
		require.Len(t, res.GetLinks(), 1)
		assert.Equal(t, tc.want, res.GetLinks()[0].GetHref())
	}

	u, _ := parseURL("https://hooks.example/a/b", false)
	assert.Equal(t, "https://hooks.example/m/1", receipt(u, "/m/1"), "a relative Location on an https endpoint")

	// A relative Location resolves against the endpoint's origin only: the endpoint's path
	// and query (fake tokens here) never reach the link.
	const token = "fake-token-not-a-secret"
	secret, msg := parseURL("https://hooks.example/services/T0/B0/"+token+"?token="+token, false)
	require.Empty(t, msg)
	for location, want := range map[string]string{
		"#r":     "https://hooks.example#r",
		"?x":     "https://hooks.example?x",
		"m/1":    "https://hooks.example/m/1",
		"../m/1": "https://hooks.example/m/1",
	} {
		got := receipt(secret, location)
		assert.Equal(t, want, got, location)
		assert.NotContains(t, got, token, location)
	}
}

func TestFailuresWithoutRequest(t *testing.T) {
	r := newReceiver(t)

	t.Run("not configured", func(t *testing.T) {
		res, err := New().Apply(context.Background(), request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"))
		require.NoError(t, err)
		assert.Equal(t, failed("plugin is not configured"), res)
	})

	p, _ := newTestPlugin(t, map[string]any{})
	for name, tc := range map[string]struct {
		req  *proto.EffectRequest
		want string
	}{
		"unknown endpoint": {
			request(t, effectDoc(map[string]any{"target": map[string]any{"identity": "webhook-endpoint:audit", "scheme": "webhook-endpoint", "value": "audit"}}), actionConfig(r.url(), nil), "resolve"),
			`no endpoint "audit" in action post-to-inbox`,
		},
		"other scheme": {
			request(t, effectDoc(map[string]any{"target": map[string]any{"identity": "slack-channel:x", "scheme": "slack-channel", "value": "x"}}), actionConfig(r.url(), nil), "resolve"),
			`target scheme "slack-channel" is not supported (only webhook-endpoint)`,
		},
		"invalid action config": {
			request(t, effectDoc(nil), map[string]any{"endpoints": map[string]any{}}, "resolve"),
			"invalid action config: endpoints: at least one endpoint is required",
		},
		"bad document": {
			&proto.EffectRequest{Action: "post-to-inbox", EffectDocument: []byte(`{}`)},
			"effect document has no id",
		},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := p.Apply(context.Background(), tc.req)
			require.NoError(t, err, "Apply never returns a Go error")
			assert.Equal(t, failed(tc.want), res)
		})
	}
	assert.Empty(t, r.requests())
}
