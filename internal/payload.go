package internal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Event types: effect.apply for Apply, effect.clear for Clear.
const (
	TypeApply = "effect.apply"
	TypeClear = "effect.clear"
)

// effectInfo is what the plugin reads of an effect document.
type effectInfo struct {
	ID         string `json:"id"`
	Generation int64  `json:"generation"`
	Transition string `json:"transition"`
	State      string `json:"state"`
	Target     struct {
		Scheme string `json:"scheme"`
		Value  string `json:"value"`
	} `json:"target"`
	Applied *struct {
		Generation int64  `json:"generation"`
		Status     string `json:"status"`
	} `json:"applied"`
}

func parseEffect(raw []byte) (*effectInfo, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty effect document")
	}
	var e effectInfo
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, fmt.Errorf("decode effect document: %w", err)
	}
	if e.ID == "" {
		return nil, errors.New("effect document has no id")
	}
	return &e, nil
}

// eventType is the call the agent makes for the effect: Clear for the cleared, disabled
// and removed transitions and any inactive effect, Apply otherwise.
func (e *effectInfo) eventType() string {
	switch {
	case e.Transition == "cleared", e.Transition == "disabled", e.Transition == "removed", e.State == "inactive":
		return TypeClear
	}
	return TypeApply
}

// buildBody renders the webhook body (payload schema v1): a Standard Webhooks envelope
// whose data carries the endpoint, the action, on_clear and the projected effect.
func buildBody(eventType string, at time.Time, endpoint, action, onClear string, doc []byte, subjectDocuments bool) ([]byte, error) {
	effect, err := projectEffect(doc, subjectDocuments)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"type":      eventType,
		"timestamp": at.UTC().Format(time.RFC3339),
		"data": map[string]any{
			"endpoint":        endpoint,
			"effector-action": action,
			"on-clear":        onClear,
			"effect":          effect,
		},
	})
}

// projectEffect returns the effect document without applied (the plugin's own bookkeeping)
// and, unless subjectDocuments, without trigger.subjects[].document and
// trigger.event.document. Everything else, fields added to effects later included, is
// passed on; numbers are kept as written.
func projectEffect(doc []byte, subjectDocuments bool) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var eff map[string]any
	if err := dec.Decode(&eff); err != nil {
		return nil, fmt.Errorf("decode effect document: %w", err)
	}
	delete(eff, "applied")
	if trigger, ok := eff["trigger"].(map[string]any); ok && !subjectDocuments {
		subjects, _ := trigger["subjects"].([]any)
		for _, s := range subjects {
			if s, ok := s.(map[string]any); ok {
				delete(s, "document")
			}
		}
		if event, ok := trigger["event"].(map[string]any); ok {
			delete(event, "document")
		}
	}
	return eff, nil
}
