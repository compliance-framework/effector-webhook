// Package internal implements the webhook effector: one signed Standard Webhooks POST per
// Apply or Clear, carrying the effect document, to a named endpoint of the action's config.
package internal

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

// Version is set at build time (-ldflags "-X .../internal.Version=...").
var Version = "dev"

const (
	effectType   = "dispatch"
	targetScheme = "webhook-endpoint"

	// reconcileMargin is the time Reconcile keeps, beyond one attempt's timeout, to return
	// its outcomes before the call's deadline.
	reconcileMargin = time.Second
)

// Plugin is the webhook effector.
type Plugin struct {
	mu     sync.RWMutex
	sender *sender

	// sent maps an effect ID to the generation and type this process last delivered, so
	// Reconcile doesn't re-send what Apply or Clear delivered before its status reached the
	// API.
	sentMu sync.Mutex
	sent   map[string]string

	client *http.Client
	now    func() time.Time
	sleep  func(context.Context, time.Duration) error
}

var _ effector.Effector = (*Plugin)(nil)

// New returns an unconfigured plugin.
func New() *Plugin {
	return &Plugin{sent: map[string]string{}, client: newHTTPClient(), now: time.Now, sleep: sleepCtx}
}

// Describe returns the manifest: one dispatch capability with the webhook-endpoint scheme.
func (p *Plugin) Describe(context.Context) (*proto.Manifest, error) {
	return &proto.Manifest{
		Name:               "webhook",
		Version:            Version,
		PluginConfigSchema: []byte(pluginConfigSchema),
		Capabilities: []*proto.Capability{{
			Effect:         effectType,
			DefaultOnClear: "resolve",
			RuleKinds:      []string{"state", "event"},
			TargetSchemes: []*proto.TargetScheme{{
				Name:         targetScheme,
				ValuePattern: endpointPattern,
				Description:  "A named endpoint from the action's endpoints config",
				Example:      "inbox",
			}},
			ActionConfigSchema: []byte(actionConfigSchema),
		}},
	}, nil
}

// Configure validates the plugin config. It makes no network call.
func (p *Plugin) Configure(_ context.Context, req *proto.ConfigureRequest, _ effector.Helper) (*proto.ConfigureResponse, error) {
	cfg, err := ParsePluginConfig(req.GetConfig().AsMap())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sender = &sender{client: p.client, timeout: cfg.Timeout, maxAttempts: cfg.MaxAttempts,
		userAgent: "ccf-effector-webhook/" + Version, now: p.now, sleep: p.sleep}
	return &proto.ConfigureResponse{}, nil
}

// ValidateAction validates one action's config.
func (p *Plugin) ValidateAction(_ context.Context, req *proto.ValidateActionRequest) (*proto.ValidateActionResponse, error) {
	var errs []string
	if e := req.GetEffect(); e != "" && e != effectType {
		errs = append(errs, fmt.Sprintf("effect: %q is not supported (only %q)", e, effectType))
	}
	_, cfgErrs := ParseActionConfig(req.GetConfig().AsMap())
	return &proto.ValidateActionResponse{Errors: append(errs, cfgErrs...)}, nil
}

// Apply sends effect.apply.
func (p *Plugin) Apply(ctx context.Context, req *proto.EffectRequest) (*proto.Result, error) {
	res, _ := p.deliver(ctx, req, TypeApply, true)
	return res, nil
}

// Clear sends effect.clear, unless on_clear is none.
func (p *Plugin) Clear(ctx context.Context, req *proto.EffectRequest) (*proto.Result, error) {
	res, _ := p.deliver(ctx, req, TypeClear, true)
	return res, nil
}

// Reconcile re-sends only what may not have arrived: effects whose applied generation is
// behind, or whose applied status is failed, unless this process already delivered that
// generation and type. It returns outcomes only for the effects it sent.
//
// Each send is a single attempt (the agent's state retry and the next Reconcile cover
// failures), and no send starts once the time left before ctx's deadline is under one
// attempt's timeout plus reconcileMargin, so the outcomes so far are returned in time.
func (p *Plugin) Reconcile(ctx context.Context, req *proto.ReconcileRequest) (*proto.ReconcileResponse, error) {
	resp := &proto.ReconcileResponse{}
	held := map[string]bool{}
	p.mu.RLock()
	s := p.sender
	p.mu.RUnlock()
	deadline, hasDeadline := ctx.Deadline()
	for _, er := range req.GetEffects() {
		eff, err := parseEffect(er.GetEffectDocument())
		if err != nil {
			continue
		}
		held[eff.ID] = true
		owed := eff.Applied == nil || eff.Applied.Generation < eff.Generation || eff.Applied.Status == effector.StatusFailed
		if ctx.Err() != nil || !owed || p.wasSent(eff.ID, sentKey(eff.Generation, eff.eventType())) {
			continue
		}
		if s != nil && hasDeadline && time.Until(deadline) < s.timeout+reconcileMargin {
			continue // keep walking: held must list every effect
		}
		if res, sent := p.deliver(ctx, er, eff.eventType(), false); sent {
			resp.Outcomes = append(resp.Outcomes, &proto.ReconcileOutcome{EffectId: eff.ID, Result: res})
		}
	}
	// Reconcile carries every effect the agent holds for this plugin: forget the others.
	p.sentMu.Lock()
	for id := range p.sent {
		if !held[id] {
			delete(p.sent, id)
		}
	}
	p.sentMu.Unlock()
	return resp, nil
}

// deliver makes the call's POST and maps it to a Result: up to max_attempts attempts with
// retry, else one. sent reports whether a request was made. It never returns a Go error:
// failures are failed Results.
func (p *Plugin) deliver(ctx context.Context, req *proto.EffectRequest, eventType string, retry bool) (res *proto.Result, sent bool) {
	p.mu.RLock()
	s := p.sender
	p.mu.RUnlock()
	if s == nil {
		return failed("plugin is not configured"), false
	}
	eff, err := parseEffect(req.GetEffectDocument())
	if err != nil {
		return failed(err.Error()), false
	}
	cfg, errs := ParseActionConfig(req.GetActionConfig().AsMap())
	if len(errs) > 0 {
		return failed("invalid action config: " + strings.Join(errs, "; ")), false
	}
	onClear := req.GetOnClear()
	if onClear == "" {
		onClear = "resolve"
	}
	if eventType == TypeClear && onClear == "none" {
		return &proto.Result{Status: effector.StatusApplied, Message: "on_clear none: not sent"}, false
	}
	if eff.Target.Scheme != targetScheme {
		return failed(fmt.Sprintf("target scheme %q is not supported (only %s)", eff.Target.Scheme, targetScheme)), false
	}
	ep, ok := cfg.Endpoints[eff.Target.Value]
	if !ok {
		return failed(fmt.Sprintf("no endpoint %q in action %s", eff.Target.Value, req.GetAction())), false
	}
	body, err := buildBody(eventType, s.now(), ep.Name, req.GetAction(), onClear, req.GetEffectDocument(), cfg.SubjectDocuments)
	if err != nil {
		return failed(err.Error()), false
	}
	m := message{endpoint: ep, id: webhookID(eff.ID, eff.Generation, eventType), body: body}
	attempts := 1
	if retry {
		attempts = s.maxAttempts
	}
	o := s.send(ctx, m, attempts)
	if o.ok() {
		p.sentMu.Lock()
		p.sent[eff.ID] = sentKey(eff.Generation, eventType)
		p.sentMu.Unlock()
	}
	return result(o, m, eventType, eff.Generation), true
}

func result(o outcome, m message, eventType string, generation int64) *proto.Result {
	name := m.endpoint.Name
	res := &proto.Result{Status: effector.StatusFailed}
	switch {
	case o.ok():
		res.Status = effector.StatusApplied
		res.Message = fmt.Sprintf("delivered to %s (HTTP %d)", name, o.status)
		if href := receipt(m.endpoint.URL, o.location); href != "" {
			res.Links = []*proto.Link{{Rel: "receipt", Href: href, Title: "Open in " + name}}
		}
	case o.err != nil:
		res.Message = fmt.Sprintf("POST to %s failed after %d attempt(s): %v", name, o.attempts, o.err)
	default:
		res.Message = fmt.Sprintf("HTTP %d from %s after %d attempt(s)", o.status, name, o.attempts)
		if o.status >= 300 && o.status < 400 {
			res.Message += " (redirects are not followed)"
		}
	}
	if o.note != "" {
		res.Message += "; " + o.note
	}
	res.Refs, _ = structpb.NewStruct(map[string]any{"last": map[string]any{
		"webhook-id":  m.id,
		"type":        eventType,
		"generation":  generation,
		"http-status": o.status,
		"at":          o.at.UTC().Format(time.RFC3339),
	}})
	return res
}

// receipt resolves a 2xx response's Location against the endpoint's origin, keeping it
// only if it is https with a host (the agent and the API drop any other link). The
// endpoint's path, query and userinfo are never used: they may hold a credential, and the
// link is shown in the CCF UI.
func receipt(base *url.URL, location string) string {
	ref, err := url.Parse(location)
	if location == "" || err != nil {
		return ""
	}
	origin := &url.URL{Scheme: base.Scheme, Host: base.Host}
	if u := origin.ResolveReference(ref); u.Scheme == "https" && u.Host != "" {
		return u.String()
	}
	return ""
}

func sentKey(generation int64, eventType string) string {
	return fmt.Sprintf("%d/%s", generation, eventType)
}

func (p *Plugin) wasSent(id, key string) bool {
	p.sentMu.Lock()
	defer p.sentMu.Unlock()
	return p.sent[id] == key
}

func failed(msg string) *proto.Result {
	return &proto.Result{Status: effector.StatusFailed, Message: msg}
}
