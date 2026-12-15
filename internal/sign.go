package internal

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"strconv"
	"strings"
)

// webhookID is the Standard Webhooks message ID of one effect generation and event type:
// "msg_" and the first 26 characters of the lowercase, unpadded base32 of
// sha256(effect-id "|" generation "|" type). It is the same for every send of that
// generation and type (an in-call retry, an agent retry, a restart replay, Reconcile), so
// receivers deduplicate on it.
func webhookID(effectID string, generation int64, eventType string) string {
	sum := sha256.Sum256([]byte(effectID + "|" + strconv.FormatInt(generation, 10) + "|" + eventType))
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:])
	return "msg_" + strings.ToLower(enc[:26])
}

// sign returns the Standard Webhooks v1 signature header value:
// "v1," + base64(HMAC-SHA256(secret, id "." timestamp "." body)).
func sign(secret []byte, id string, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(id + "." + strconv.FormatInt(timestamp, 10) + "."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}
