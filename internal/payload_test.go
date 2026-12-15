package internal

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func decodeBody(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	return m
}

func TestBuildBodyEnvelope(t *testing.T) {
	doc := effectDoc(map[string]any{
		"applied":   map[string]any{"generation": 2, "status": "applied", "refs": map[string]any{"last": "x"}},
		"new-field": map[string]any{"kept": true},
	})
	raw, err := json.Marshal(doc)
	require.NoError(t, err)

	body, err := buildBody(TypeApply, fixedNow, "inbox", "post-to-inbox", "resolve", raw, false)
	require.NoError(t, err)
	m := decodeBody(t, body)
	assert.Equal(t, "effect.apply", m["type"])
	assert.Equal(t, "2026-12-14T10:00:00Z", m["timestamp"])
	data := m["data"].(map[string]any)
	assert.Equal(t, "inbox", data["endpoint"])
	assert.Equal(t, "post-to-inbox", data["effector-action"])
	assert.Equal(t, "resolve", data["on-clear"])

	eff := data["effect"].(map[string]any)
	assert.NotContains(t, eff, "applied", "applied is the plugin's own bookkeeping")
	assert.Equal(t, map[string]any{"kept": true}, eff["new-field"], "fields the API adds later are passed on")
	assert.Equal(t, "eff_7f3c", eff["id"])
	assert.EqualValues(t, 3, eff["generation"])
	assert.Equal(t, "activated", eff["transition"])
	assert.Equal(t, map[string]any{"ui": "https://ccf.example/admin/rules/rule-1/effects/eff_7f3c"}, eff["links"])
	assert.Equal(t, "webhook-endpoint:inbox", eff["target"].(map[string]any)["identity"])
}

func TestBuildBodyRedactsDocuments(t *testing.T) {
	doc := effectDoc(nil)
	trigger := doc["trigger"].(map[string]any)
	trigger["event"] = map[string]any{"type": "push", "occurred-at": "2026-12-14T09:00:00Z", "document": map[string]any{"email": "bob@example.com"}}
	trigger["subjects"] = append(trigger["subjects"].([]any), map[string]any{"id": "subj-2", "title": "No document"})
	raw, err := json.Marshal(doc)
	require.NoError(t, err)

	t.Run("off by default", func(t *testing.T) {
		body, err := buildBody(TypeApply, fixedNow, "inbox", "a", "resolve", raw, false)
		require.NoError(t, err)
		assert.NotContains(t, string(body), "alice@example.com")
		assert.NotContains(t, string(body), "bob@example.com")
		tr := decodeBody(t, body)["data"].(map[string]any)["effect"].(map[string]any)["trigger"].(map[string]any)
		subjects := tr["subjects"].([]any)
		require.Len(t, subjects, 2)
		s := subjects[0].(map[string]any)
		assert.NotContains(t, s, "document")
		assert.Equal(t, "File has valid attestation", s["title"])
		assert.Equal(t, "https://ccf.example/evidence/history/1", s["url"])
		ev := tr["event"].(map[string]any)
		assert.NotContains(t, ev, "document")
		assert.Equal(t, "push", ev["type"])
		assert.Equal(t, map[string]any{"entered": []any{"subj-1"}, "left": []any{}}, tr["changes"])
	})

	t.Run("subject_documents on", func(t *testing.T) {
		body, err := buildBody(TypeApply, fixedNow, "inbox", "a", "resolve", raw, true)
		require.NoError(t, err)
		assert.Contains(t, string(body), "alice@example.com")
		assert.Contains(t, string(body), "bob@example.com")
	})

	t.Run("null event and missing trigger", func(t *testing.T) {
		for _, d := range []map[string]any{effectDoc(nil), func() map[string]any { d := effectDoc(nil); delete(d, "trigger"); return d }()} {
			raw, err := json.Marshal(d)
			require.NoError(t, err)
			_, err = buildBody(TypeClear, fixedNow, "inbox", "a", "revert", raw, false)
			require.NoError(t, err)
		}
	})
}

func TestBuildBodyKeepsNumbersAsWritten(t *testing.T) {
	raw := []byte(`{"id":"e","generation":3,"trigger":{"subjects":[{"id":"s","document":{"n":12345678901234567890}}]}}`)
	body, err := buildBody(TypeApply, fixedNow, "inbox", "a", "resolve", raw, true)
	require.NoError(t, err)
	assert.Contains(t, string(body), `"n":12345678901234567890`)
	assert.Contains(t, string(body), `"generation":3`)
}

func TestParseEffect(t *testing.T) {
	_, err := parseEffect(nil)
	assert.EqualError(t, err, "empty effect document")
	_, err = parseEffect([]byte(`{"type":"effect.apply","effect":{"id":"x"}}`))
	assert.EqualError(t, err, "effect document has no id")
	_, err = parseEffect([]byte(`not json`))
	assert.ErrorContains(t, err, "decode effect document")
}

func TestEventType(t *testing.T) {
	for _, tc := range []struct {
		transition, state, want string
	}{
		{"activated", "active", TypeApply},
		{"updated", "active", TypeApply},
		{"repeated", "active", TypeApply},
		{"finished", "finished", TypeApply},
		{"redelivered", "active", TypeApply},
		{"occurred", "occurred", TypeApply},
		{"cleared", "inactive", TypeClear},
		{"disabled", "inactive", TypeClear},
		{"removed", "inactive", TypeClear},
		{"redelivered", "inactive", TypeClear},
	} {
		e := &effectInfo{Transition: tc.transition, State: tc.state}
		assert.Equal(t, tc.want, e.eventType(), tc.transition+"/"+tc.state)
	}
}
