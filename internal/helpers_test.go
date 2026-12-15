package internal

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/agent/effector/proto"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

// testSecret is an obviously fake Standard Webhooks secret (32 bytes of "x").
var testSecret = "whsec_" + base64.StdEncoding.EncodeToString([]byte("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"))

// received is one request the receiver got.
type received struct {
	header   http.Header
	body     []byte
	verified bool
}

// receiver is an httptest server that verifies Standard Webhooks signatures with
// testSecret and answers with the next queued response (200 once the queue is empty).
type receiver struct {
	srv       *httptest.Server
	mu        sync.Mutex
	got       []received
	responses []func(http.ResponseWriter)
}

func newReceiver(t *testing.T) *receiver {
	t.Helper()
	r := &receiver{}
	secret, err := base64.StdEncoding.DecodeString(testSecret[len("whsec_"):])
	require.NoError(t, err)
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		ts, _ := strconv.ParseInt(req.Header.Get("webhook-timestamp"), 10, 64)
		want := sign(secret, req.Header.Get("webhook-id"), ts, body)
		r.mu.Lock()
		r.got = append(r.got, received{header: req.Header.Clone(), body: body, verified: want == req.Header.Get("webhook-signature")})
		var respond func(http.ResponseWriter)
		if len(r.responses) > 0 {
			respond, r.responses = r.responses[0], r.responses[1:]
		}
		r.mu.Unlock()
		if respond == nil {
			w.WriteHeader(http.StatusOK)
			return
		}
		respond(w)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) url() string { return r.srv.URL + "/hooks/inbox" }

// queue adds responses: each is a status, with optional headers.
func (r *receiver) queue(status int, headers ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.responses = append(r.responses, func(w http.ResponseWriter) {
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		w.WriteHeader(status)
	})
}

// queueFunc adds a response written by f.
func (r *receiver) queueFunc(f func(http.ResponseWriter)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.responses = append(r.responses, f)
}

func (r *receiver) requests() []received {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]received(nil), r.got...)
}

// body decodes the i-th request body.
func (r *receiver) body(t *testing.T, i int) map[string]any {
	t.Helper()
	reqs := r.requests()
	require.Greater(t, len(reqs), i)
	var m map[string]any
	require.NoError(t, json.Unmarshal(reqs[i].body, &m))
	return m
}

// sleeps records the waits between attempts without sleeping.
type sleeps struct {
	mu sync.Mutex
	d  []time.Duration
}

func (s *sleeps) sleep(ctx context.Context, d time.Duration) error {
	s.mu.Lock()
	s.d = append(s.d, d)
	s.mu.Unlock()
	return ctx.Err()
}

func (s *sleeps) waits() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Duration(nil), s.d...)
}

var fixedNow = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

// newTestPlugin returns a configured plugin that records its sleeps.
func newTestPlugin(t *testing.T, pluginConfig map[string]any) (*Plugin, *sleeps) {
	t.Helper()
	p := New()
	s := &sleeps{}
	p.sleep = s.sleep
	p.now = func() time.Time { return fixedNow }
	cfg, err := structpb.NewStruct(pluginConfig)
	require.NoError(t, err)
	_, err = p.Configure(context.Background(), &proto.ConfigureRequest{Config: cfg}, nil)
	require.NoError(t, err)
	return p, s
}

// actionConfig is an action config with one http endpoint named inbox at url.
func actionConfig(url string, extra map[string]any) map[string]any {
	cfg := map[string]any{"endpoints": map[string]any{
		"inbox": map[string]any{"url": url, "secret": testSecret, "allow_http": true},
	}}
	for k, v := range extra {
		cfg[k] = v
	}
	return cfg
}

// effectDoc is an effect document; fields in over replace the defaults.
func effectDoc(over map[string]any) map[string]any {
	doc := map[string]any{
		"id":           "eff_7f3c",
		"generation":   3,
		"transition":   "activated",
		"state":        "active",
		"active-since": "2026-12-14T09:59:00Z",
		"rule":         map[string]any{"id": "rule-1", "name": "Attestation signer failing", "kind": "state"},
		"action":       map[string]any{"rule-action-id": "ra-1", "effector-action": "post-to-inbox", "effect": "dispatch", "params": map[string]any{}},
		"target":       map[string]any{"identity": "webhook-endpoint:inbox", "scheme": "webhook-endpoint", "value": "inbox"},
		"trigger": map[string]any{
			"source": "evidence",
			"subjects": []any{map[string]any{
				"id": "subj-1", "title": "File has valid attestation", "url": "https://ccf.example/evidence/history/1",
				"document": map[string]any{"labels": map[string]any{"owner": "alice@example.com"}},
			}},
			"changes": map[string]any{"entered": []any{"subj-1"}, "left": []any{}},
			"event":   nil,
		},
		"exceptions": []any{},
		"links":      map[string]any{"ui": "https://ccf.example/admin/rules/rule-1/effects/eff_7f3c"},
	}
	for k, v := range over {
		doc[k] = v
	}
	return doc
}

func request(t *testing.T, doc map[string]any, cfg map[string]any, onClear string) *proto.EffectRequest {
	t.Helper()
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	s, err := structpb.NewStruct(cfg)
	require.NoError(t, err)
	return &proto.EffectRequest{Action: "post-to-inbox", ActionConfig: s, EffectDocument: raw, OnClear: onClear}
}
