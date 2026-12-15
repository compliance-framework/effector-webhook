package internal

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// endpointPattern is the webhook-endpoint scheme's value pattern, which endpoint names
// must match.
const endpointPattern = `^[a-z0-9][a-z0-9-]{0,62}$`

var endpointName = regexp.MustCompile(endpointPattern)

// PluginConfig is plugins.<p>.config, whose values the agent passes as strings.
type PluginConfig struct {
	Timeout     time.Duration // per HTTP attempt
	MaxAttempts int           // attempts inside one Apply or Clear
}

// ActionConfig is plugins.<p>.actions.<a>.config, ${env:NAME} already resolved.
type ActionConfig struct {
	Endpoints        map[string]*Endpoint
	SubjectDocuments bool
}

// Endpoint is one named receiver.
type Endpoint struct {
	Name   string
	URL    *url.URL
	Secret []byte // decoded from whsec_<base64>
}

// ParsePluginConfig validates the plugin config and fills in defaults.
func ParsePluginConfig(raw map[string]any) (*PluginConfig, error) {
	cfg := &PluginConfig{Timeout: 10 * time.Second, MaxAttempts: 3}
	var errs []string
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		s, _ := raw[k].(string)
		switch k {
		case "timeout":
			d, err := time.ParseDuration(s)
			if err != nil || d <= 0 {
				errs = append(errs, "timeout: must be a positive duration such as 10s")
			}
			cfg.Timeout = d
		case "max_attempts":
			n, err := strconv.Atoi(s)
			if err != nil || n < 1 || n > 10 {
				errs = append(errs, "max_attempts: must be a whole number from 1 to 10")
			}
			cfg.MaxAttempts = n
		default:
			errs = append(errs, k+": unknown key")
		}
	}
	if len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "; "))
	}
	return cfg, nil
}

// ParseActionConfig validates an action config and returns every problem found. Messages
// never repeat a URL or secret: either may hold a credential resolved from ${env:}.
func ParseActionConfig(raw map[string]any) (*ActionConfig, []string) {
	cfg := &ActionConfig{Endpoints: map[string]*Endpoint{}}
	var errs []string
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		switch k {
		case "endpoints":
			m, ok := raw[k].(map[string]any)
			if !ok {
				errs = append(errs, "endpoints: must be a map of endpoint name to {url, secret}")
				continue
			}
			if len(m) == 0 {
				errs = append(errs, "endpoints: at least one endpoint is required")
			}
			for _, name := range slices.Sorted(maps.Keys(m)) {
				ep, epErrs := parseEndpoint(name, m[name])
				errs = append(errs, epErrs...)
				if ep != nil {
					cfg.Endpoints[name] = ep
				}
			}
		case "subject_documents":
			b, ok := raw[k].(bool)
			if !ok {
				errs = append(errs, "subject_documents: must be true or false")
			}
			cfg.SubjectDocuments = b
		default:
			errs = append(errs, k+": unknown key")
		}
	}
	if _, ok := raw["endpoints"]; !ok {
		errs = append(errs, "endpoints: is required")
	}
	return cfg, errs
}

func parseEndpoint(name string, v any) (*Endpoint, []string) {
	p := "endpoints." + name
	if !endpointName.MatchString(name) {
		return nil, []string{fmt.Sprintf("%s: endpoint names must match %s", p, endpointPattern)}
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, []string{p + ": must be a map with url and secret"}
	}
	var errs []string
	allowHTTP, ok := m["allow_http"].(bool)
	if _, present := m["allow_http"]; present && !ok {
		errs = append(errs, p+".allow_http: must be true or false")
	}
	ep := &Endpoint{Name: name}
	for _, k := range []string{"url", "secret"} {
		if _, present := m[k]; !present {
			errs = append(errs, p+"."+k+": is required")
		}
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		var msg string
		switch k {
		case "url":
			ep.URL, msg = parseURL(m[k], allowHTTP)
		case "secret":
			ep.Secret, msg = parseSecret(m[k])
		case "allow_http":
		default:
			msg = "unknown key"
		}
		if msg != "" {
			errs = append(errs, p+"."+k+": "+msg)
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return ep, nil
}

func parseURL(v any, allowHTTP bool) (*url.URL, string) {
	s, _ := v.(string)
	u, err := url.Parse(s)
	switch {
	case err != nil || u.Opaque != "" || u.Hostname() == "":
		return nil, "must be an absolute http(s) URL with a host"
	case u.Scheme == "http" && !allowHTTP:
		return nil, "must be https (set allow_http: true for an internal http receiver)"
	case u.Scheme != "https" && u.Scheme != "http":
		return nil, "must be an https URL"
	case u.User != nil:
		return nil, "must not contain userinfo"
	case strings.Contains(s, "#"):
		return nil, "must not contain a fragment"
	}
	return u, ""
}

func parseSecret(v any) ([]byte, string) {
	s, _ := v.(string)
	b64, ok := strings.CutPrefix(s, "whsec_")
	if !ok {
		return nil, "must be a Standard Webhooks secret (whsec_<base64>), given as ${env:NAME}"
	}
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, "the part after whsec_ must be standard base64"
	}
	if len(b) < 24 || len(b) > 64 {
		return nil, fmt.Sprintf("must decode to 24-64 bytes, not %d", len(b))
	}
	return b, ""
}

const pluginConfigSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "timeout": {"type": "string", "default": "10s", "description": "Timeout for each HTTP attempt (a Go duration)"},
    "max_attempts": {"type": "string", "pattern": "^([1-9]|10)$", "default": "3", "description": "Attempts inside one Apply or Clear, bounded by apply_timeout"}
  }
}`

const actionConfigSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["endpoints"],
  "properties": {
    "endpoints": {
      "type": "object",
      "minProperties": 1,
      "propertyNames": {"pattern": "^[a-z0-9][a-z0-9-]{0,62}$"},
      "additionalProperties": {
        "type": "object",
        "additionalProperties": false,
        "required": ["url", "secret"],
        "properties": {
          "url": {"type": "string", "format": "uri", "description": "Receiver URL: https, or http with allow_http; no userinfo or fragment"},
          "secret": {"type": "string", "pattern": "^whsec_", "description": "Standard Webhooks secret (whsec_<base64> of 24-64 bytes). Give it as ${env:NAME}"},
          "allow_http": {"type": "boolean", "default": false, "description": "Allow an http:// URL, for internal receivers"}
        }
      }
    },
    "subject_documents": {"type": "boolean", "default": false, "description": "Include subject and event documents in the payload (they can hold emails and Slack IDs)"}
  }
}`
