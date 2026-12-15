package internal

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParsePluginConfig(t *testing.T) {
	cfg, err := ParsePluginConfig(map[string]any{})
	require.NoError(t, err)
	assert.Equal(t, &PluginConfig{Timeout: 10 * time.Second, MaxAttempts: 3}, cfg)

	cfg, err = ParsePluginConfig(map[string]any{"timeout": "2s", "max_attempts": "5"})
	require.NoError(t, err)
	assert.Equal(t, &PluginConfig{Timeout: 2 * time.Second, MaxAttempts: 5}, cfg)

	for name, tc := range map[string]struct {
		raw  map[string]any
		want string
	}{
		"bad timeout":       {map[string]any{"timeout": "soon"}, "timeout: must be a positive duration"},
		"zero timeout":      {map[string]any{"timeout": "0s"}, "timeout: must be a positive duration"},
		"non-string":        {map[string]any{"timeout": 10.0}, "timeout: must be a positive duration"},
		"zero attempts":     {map[string]any{"max_attempts": "0"}, "max_attempts: must be a whole number from 1 to 10"},
		"too many attempts": {map[string]any{"max_attempts": "11"}, "max_attempts: must be a whole number from 1 to 10"},
		"word attempts":     {map[string]any{"max_attempts": "three"}, "max_attempts: must be a whole number"},
		"unknown key":       {map[string]any{"url": "https://x.example"}, "url: unknown key"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParsePluginConfig(tc.raw)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestParseActionConfigValid(t *testing.T) {
	cfg, errs := ParseActionConfig(map[string]any{
		"endpoints": map[string]any{
			"inbox": map[string]any{"url": "https://hooks.example/inbox?team=a", "secret": testSecret},
			"audit": map[string]any{"url": "http://inbox:8080/hooks/audit", "secret": testSecret, "allow_http": true},
		},
		"subject_documents": true,
	})
	require.Empty(t, errs)
	assert.True(t, cfg.SubjectDocuments)
	require.Len(t, cfg.Endpoints, 2)
	assert.Equal(t, "https://hooks.example/inbox?team=a", cfg.Endpoints["inbox"].URL.String())
	assert.Equal(t, "audit", cfg.Endpoints["audit"].Name)
	assert.Equal(t, []byte(strings.Repeat("x", 32)), cfg.Endpoints["inbox"].Secret)

	cfg, errs = ParseActionConfig(actionConfig("http://inbox:8080/hooks/inbox", nil))
	require.Empty(t, errs)
	assert.False(t, cfg.SubjectDocuments, "subject_documents defaults to false")
}

func TestParseActionConfigInvalid(t *testing.T) {
	secretOf := func(n int) string {
		return "whsec_" + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("s", n)))
	}
	ep := func(fields map[string]any) map[string]any {
		return map[string]any{"endpoints": map[string]any{"inbox": fields}}
	}
	for name, tc := range map[string]struct {
		raw  map[string]any
		want string
	}{
		"no endpoints":        {map[string]any{}, "endpoints: is required"},
		"empty endpoints":     {map[string]any{"endpoints": map[string]any{}}, "endpoints: at least one endpoint is required"},
		"endpoints not a map": {map[string]any{"endpoints": "inbox"}, "endpoints: must be a map"},
		"unknown key":         {map[string]any{"endpoints": map[string]any{"inbox": map[string]any{"url": "https://h.example", "secret": testSecret}}, "headers": map[string]any{}}, "headers: unknown key"},
		"bad endpoint name":   {map[string]any{"endpoints": map[string]any{"Inbox_1": map[string]any{"url": "https://h.example", "secret": testSecret}}}, "endpoints.Inbox_1: endpoint names must match"},
		"endpoint not a map":  {map[string]any{"endpoints": map[string]any{"inbox": "https://h.example"}}, "endpoints.inbox: must be a map"},
		"unknown endpoint key": {ep(map[string]any{"url": "https://h.example", "secret": testSecret, "method": "PUT"}),
			"endpoints.inbox.method: unknown key"},
		"missing url":            {ep(map[string]any{"secret": testSecret}), "endpoints.inbox.url: is required"},
		"missing secret":         {ep(map[string]any{"url": "https://h.example"}), "endpoints.inbox.secret: is required"},
		"relative url":           {ep(map[string]any{"url": "/hooks", "secret": testSecret}), "endpoints.inbox.url: must be an absolute http(s) URL"},
		"ftp url":                {ep(map[string]any{"url": "ftp://h.example/x", "secret": testSecret}), "endpoints.inbox.url: must be an https URL"},
		"http without allow":     {ep(map[string]any{"url": "http://h.example", "secret": testSecret}), "endpoints.inbox.url: must be https (set allow_http: true"},
		"http with allow false":  {ep(map[string]any{"url": "http://h.example", "secret": testSecret, "allow_http": false}), "must be https"},
		"userinfo":               {ep(map[string]any{"url": "https://user:pw@h.example", "secret": testSecret}), "endpoints.inbox.url: must not contain userinfo"},
		"fragment":               {ep(map[string]any{"url": "https://h.example/x#frag", "secret": testSecret}), "endpoints.inbox.url: must not contain a fragment"},
		"empty fragment":         {ep(map[string]any{"url": "https://h.example/x#", "secret": testSecret}), "must not contain a fragment"},
		"allow_http string":      {ep(map[string]any{"url": "http://h.example", "secret": testSecret, "allow_http": "true"}), "endpoints.inbox.allow_http: must be true or false"},
		"secret without prefix":  {ep(map[string]any{"url": "https://h.example", "secret": "not-a-secret"}), "endpoints.inbox.secret: must be a Standard Webhooks secret"},
		"secret not base64":      {ep(map[string]any{"url": "https://h.example", "secret": "whsec_***"}), "must be standard base64"},
		"secret too short":       {ep(map[string]any{"url": "https://h.example", "secret": secretOf(23)}), "must decode to 24-64 bytes, not 23"},
		"secret too long":        {ep(map[string]any{"url": "https://h.example", "secret": secretOf(65)}), "must decode to 24-64 bytes, not 65"},
		"subject_documents text": {map[string]any{"endpoints": map[string]any{"inbox": map[string]any{"url": "https://h.example", "secret": testSecret}}, "subject_documents": "yes"}, "subject_documents: must be true or false"},
	} {
		t.Run(name, func(t *testing.T) {
			_, errs := ParseActionConfig(tc.raw)
			require.NotEmpty(t, errs)
			assert.Contains(t, strings.Join(errs, "; "), tc.want)
		})
	}

	t.Run("secret bounds are inclusive", func(t *testing.T) {
		for _, n := range []int{24, 64} {
			_, errs := ParseActionConfig(ep(map[string]any{"url": "https://h.example", "secret": secretOf(n)}))
			assert.Empty(t, errs, n)
		}
	})
}

// Messages never repeat a URL or a secret: both may hold credentials resolved from ${env:}.
func TestParseActionConfigDoesNotLeakValues(t *testing.T) {
	_, errs := ParseActionConfig(map[string]any{"endpoints": map[string]any{
		"a": map[string]any{"url": "http://h.example/?token=fake-token-123", "secret": "whsec_fake-secret-456"},
		"b": map[string]any{"url": "https://fake-user:fake-pass-789@h.example", "secret": "fake-secret-000"},
	}})
	require.NotEmpty(t, errs)
	msg := strings.Join(errs, "; ")
	for _, v := range []string{"fake-token-123", "fake-secret-456", "fake-pass-789", "fake-secret-000"} {
		assert.NotContains(t, msg, v)
	}
}
