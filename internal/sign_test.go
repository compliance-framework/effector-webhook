package internal

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSignStandardWebhooksVector checks sign against the test vector published with the
// Standard Webhooks reference libraries (github.com/standard-webhooks/standard-webhooks).
func TestSignStandardWebhooksVector(t *testing.T) {
	secret, errMsg := parseSecret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
	require.Empty(t, errMsg)
	got := sign(secret, "msg_p5jXN8AQM9LWM0D4loKWxJek", 1614265330, []byte(`{"test": 2432232314}`))
	assert.Equal(t, "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=", got)
}

func TestSignChangesWithEveryInput(t *testing.T) {
	secret := []byte(strings.Repeat("x", 32))
	base := sign(secret, "msg_a", 1, []byte("{}"))
	assert.NotEqual(t, base, sign([]byte(strings.Repeat("y", 32)), "msg_a", 1, []byte("{}")))
	assert.NotEqual(t, base, sign(secret, "msg_b", 1, []byte("{}")))
	assert.NotEqual(t, base, sign(secret, "msg_a", 2, []byte("{}")))
	assert.NotEqual(t, base, sign(secret, "msg_a", 1, []byte("{ }")))
	sig, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(base, "v1,"))
	require.NoError(t, err)
	assert.Len(t, sig, 32)
}

func TestWebhookID(t *testing.T) {
	id := webhookID("eff_7f3c", 3, TypeApply)
	assert.Regexp(t, regexp.MustCompile(`^msg_[a-z2-7]{26}$`), id)
	assert.Equal(t, id, webhookID("eff_7f3c", 3, TypeApply), "deterministic")
	assert.NotEqual(t, id, webhookID("eff_7f3c", 4, TypeApply), "generation")
	assert.NotEqual(t, id, webhookID("eff_7f3c", 3, TypeClear), "type")
	assert.NotEqual(t, id, webhookID("eff_7f3d", 3, TypeApply), "effect")
}
