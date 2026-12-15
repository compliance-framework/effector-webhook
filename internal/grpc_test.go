package internal

import (
	"context"
	"testing"
	"time"

	"github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/hashicorp/go-plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

// nopHelper is the agent side of EffectorHelper; the plugin doesn't call it.
type nopHelper struct{}

func (nopHelper) ListEffects(context.Context, *proto.ListEffectsRequest) (*proto.ListEffectsResponse, error) {
	return &proto.ListEffectsResponse{}, nil
}

func (nopHelper) ReportStatus(context.Context, *proto.ReportStatusRequest) (*proto.ReportStatusResponse, error) {
	return &proto.ReportStatusResponse{}, nil
}

func (nopHelper) Observe(context.Context, *proto.ObserveRequest) (*proto.ObserveResponse, error) {
	return nil, status.Error(codes.Unimplemented, "not used")
}

func (nopHelper) GetContext(context.Context, *proto.GetContextRequest) (*proto.GetContextResponse, error) {
	return nil, status.Error(codes.Unimplemented, "not used")
}

// TestGRPCRoundTrip drives the plugin through the agent's go-plugin client, as the agent does.
func TestGRPCRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r := newReceiver(t)

	client, _ := plugin.TestPluginGRPCConn(t, false, map[string]plugin.Plugin{
		effector.PluginName: &effector.EffectorGRPCPlugin{Impl: New()},
	})
	t.Cleanup(func() { _ = client.Close() })
	raw, err := client.Dispense(effector.PluginName)
	require.NoError(t, err)
	agent := raw.(*effector.GRPCClient)

	m, err := agent.Describe(ctx)
	require.NoError(t, err)
	assert.Equal(t, "webhook", m.GetName())
	assert.Equal(t, "dispatch", m.GetCapabilities()[0].GetEffect())

	cfg, err := structpb.NewStruct(map[string]any{"timeout": "5s", "max_attempts": "2"})
	require.NoError(t, err)
	_, err = agent.Configure(ctx, &proto.ConfigureRequest{Config: cfg}, nopHelper{})
	require.NoError(t, err)

	actionCfg, err := structpb.NewStruct(actionConfig(r.url(), nil))
	require.NoError(t, err)
	v, err := agent.ValidateAction(ctx, &proto.ValidateActionRequest{Action: "post-to-inbox", Effect: "dispatch", Config: actionCfg})
	require.NoError(t, err)
	assert.Empty(t, v.GetErrors())

	res, err := agent.Apply(ctx, request(t, effectDoc(nil), actionConfig(r.url(), nil), "resolve"))
	require.NoError(t, err)
	assert.Equal(t, effector.StatusApplied, res.GetStatus(), res.GetMessage())
	require.Len(t, r.requests(), 1)
	assert.True(t, r.requests()[0].verified)
	assert.Equal(t, webhookID("eff_7f3c", 3, TypeApply), res.GetRefs().AsMap()["last"].(map[string]any)["webhook-id"])

	res, err = agent.Clear(ctx, request(t, effectDoc(map[string]any{"transition": "cleared", "state": "inactive"}), actionConfig(r.url(), nil), "resolve"))
	require.NoError(t, err)
	assert.Equal(t, effector.StatusApplied, res.GetStatus(), res.GetMessage())
	assert.Equal(t, "effect.clear", r.body(t, 1)["type"])
}
