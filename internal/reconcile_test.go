package internal

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func applied(generation int, status string) map[string]any {
	return map[string]any{"generation": generation, "status": status}
}

func TestReconcileSendsOnlyWhatMayNotHaveArrived(t *testing.T) {
	r := newReceiver(t)
	p, _ := newTestPlugin(t, map[string]any{})
	cfg := actionConfig(r.url(), nil)
	inactive := map[string]any{"transition": "cleared", "state": "inactive"}
	with := func(id string, over map[string]any) map[string]any {
		d := effectDoc(over)
		d["id"] = id
		return d
	}
	resp, err := p.Reconcile(context.Background(), &proto.ReconcileRequest{Effects: []*proto.EffectRequest{
		request(t, with("current", map[string]any{"applied": applied(3, "applied")}), cfg, "resolve"),
		request(t, with("waiting", map[string]any{"applied": applied(3, "waiting")}), cfg, "resolve"),
		request(t, with("behind", map[string]any{"applied": applied(2, "applied")}), cfg, "resolve"),
		request(t, with("never", nil), cfg, "resolve"),
		request(t, with("failed", map[string]any{"applied": applied(3, "failed")}), cfg, "resolve"),
		request(t, with("cleared-behind", merge(inactive, map[string]any{"applied": applied(2, "applied")})), cfg, "revert"),
		request(t, with("cleared-none", merge(inactive, map[string]any{"applied": applied(2, "applied")})), cfg, "none"),
		request(t, with("cleared-current", merge(inactive, map[string]any{"applied": applied(3, "applied")})), cfg, "resolve"),
	}})
	require.NoError(t, err)

	got := map[string]string{}
	for _, o := range resp.GetOutcomes() {
		got[o.GetEffectId()] = o.GetResult().GetStatus()
	}
	assert.Equal(t, map[string]string{
		"behind":         effector.StatusApplied,
		"never":          effector.StatusApplied,
		"failed":         effector.StatusApplied,
		"cleared-behind": effector.StatusApplied,
	}, got)

	types := map[string]string{}
	for i := range r.requests() {
		b := r.body(t, i)
		types[b["data"].(map[string]any)["effect"].(map[string]any)["id"].(string)] = b["type"].(string)
	}
	assert.Equal(t, map[string]string{
		"behind":         TypeApply,
		"never":          TypeApply,
		"failed":         TypeApply,
		"cleared-behind": TypeClear,
	}, types)
}

func TestReconcileSkipsWhatThisProcessJustDelivered(t *testing.T) {
	r := newReceiver(t)
	p, _ := newTestPlugin(t, map[string]any{})
	req := request(t, effectDoc(map[string]any{"applied": applied(2, "applied")}), actionConfig(r.url(), nil), "resolve")

	res, _ := p.Apply(context.Background(), req)
	require.Equal(t, effector.StatusApplied, res.GetStatus())
	// The agent hasn't got the API's document with applied.generation 3 yet.
	resp, err := p.Reconcile(context.Background(), &proto.ReconcileRequest{Effects: []*proto.EffectRequest{req}})
	require.NoError(t, err)
	assert.Empty(t, resp.GetOutcomes())
	assert.Len(t, r.requests(), 1)

	// The same effect cleared is a different type: it is sent.
	cleared := request(t, effectDoc(map[string]any{"transition": "cleared", "state": "inactive", "applied": applied(3, "failed")}), actionConfig(r.url(), nil), "resolve")
	resp, err = p.Reconcile(context.Background(), &proto.ReconcileRequest{Effects: []*proto.EffectRequest{cleared}})
	require.NoError(t, err)
	require.Len(t, resp.GetOutcomes(), 1)
	assert.Len(t, r.requests(), 2)
}

func TestReconcileRetriesFailedDeliveries(t *testing.T) {
	r := newReceiver(t)
	r.queue(400)
	p, _ := newTestPlugin(t, map[string]any{})
	req := request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve")

	res, _ := p.Apply(context.Background(), req)
	require.Equal(t, effector.StatusFailed, res.GetStatus())
	resp, err := p.Reconcile(context.Background(), &proto.ReconcileRequest{Effects: []*proto.EffectRequest{req}})
	require.NoError(t, err)
	require.Len(t, resp.GetOutcomes(), 1)
	assert.Equal(t, effector.StatusApplied, resp.GetOutcomes()[0].GetResult().GetStatus())
	reqs := r.requests()
	require.Len(t, reqs, 2)
	assert.Equal(t, reqs[0].header.Get("webhook-id"), reqs[1].header.Get("webhook-id"), "receivers can deduplicate the resend")
}

func TestReconcileForgetsEffectsNoLongerHeld(t *testing.T) {
	r := newReceiver(t)
	p, _ := newTestPlugin(t, map[string]any{})
	req := request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve")
	_, _ = p.Apply(context.Background(), req)
	require.Len(t, p.sent, 1)

	_, err := p.Reconcile(context.Background(), &proto.ReconcileRequest{})
	require.NoError(t, err)
	assert.Empty(t, p.sent)
}

func TestReconcileReportsNothingWithoutARequest(t *testing.T) {
	r := newReceiver(t)
	p, _ := newTestPlugin(t, map[string]any{})
	unknown := effectDoc(map[string]any{"target": map[string]any{"identity": "webhook-endpoint:audit", "scheme": "webhook-endpoint", "value": "audit"}})
	resp, err := p.Reconcile(context.Background(), &proto.ReconcileRequest{Effects: []*proto.EffectRequest{
		request(t, unknown, actionConfig(r.url(), nil), "resolve"),
		{EffectDocument: []byte(`not json`)},
	}})
	require.NoError(t, err)
	assert.Empty(t, resp.GetOutcomes())
	assert.Empty(t, r.requests())
}

func TestReconcileStopsWhenTheContextEnds(t *testing.T) {
	r := newReceiver(t)
	p, _ := newTestPlugin(t, map[string]any{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	resp, err := p.Reconcile(ctx, &proto.ReconcileRequest{Effects: []*proto.EffectRequest{
		request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"),
	}})
	require.NoError(t, err)
	assert.Empty(t, resp.GetOutcomes())
	assert.Empty(t, r.requests())
}

func TestReconcileSendsOnceAndReturnsBeforeTheDeadline(t *testing.T) {
	r := newReceiver(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) }) // runs before the server closes
	const owed = 6
	for range owed {
		r.queueFunc(func(http.ResponseWriter) { <-release }) // never answers in time
	}
	p, waits := newTestPlugin(t, map[string]any{"timeout": "300ms", "max_attempts": "3"})
	var effects []*proto.EffectRequest
	for i := range owed {
		d := effectDoc(nil)
		d["id"] = fmt.Sprintf("owed-%d", i)
		effects = append(effects, request(t, d, actionConfig(r.url(), nil), "resolve"))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := p.Reconcile(ctx, &proto.ReconcileRequest{Effects: effects})
	require.NoError(t, err)
	require.NoError(t, ctx.Err(), "Reconcile returned after its deadline")

	outcomes := resp.GetOutcomes()
	require.NotEmpty(t, outcomes, "the outcomes so far are returned")
	assert.Less(t, len(outcomes), owed, "no send starts within one timeout plus the margin of the deadline")
	assert.Len(t, r.requests(), len(outcomes), "one attempt per effect")
	assert.Empty(t, waits.waits(), "no in-call retry waits")
	for _, o := range outcomes {
		assert.Equal(t, effector.StatusFailed, o.GetResult().GetStatus())
		assert.Contains(t, o.GetResult().GetMessage(), "after 1 attempt(s)")
	}
}

func TestReconcileDoesNotRetryInsideTheCall(t *testing.T) {
	r := newReceiver(t)
	r.queue(503)
	p, waits := newTestPlugin(t, map[string]any{"max_attempts": "3"})
	resp, err := p.Reconcile(context.Background(), &proto.ReconcileRequest{Effects: []*proto.EffectRequest{
		request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"),
	}})
	require.NoError(t, err)
	require.Len(t, resp.GetOutcomes(), 1)
	assert.Equal(t, effector.StatusFailed, resp.GetOutcomes()[0].GetResult().GetStatus())
	assert.Len(t, r.requests(), 1)
	assert.Empty(t, waits.waits())
}

func merge(a, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}
