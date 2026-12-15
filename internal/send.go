package internal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// maxRetryAfter caps a Retry-After wait when the call has no deadline (the agent always
// sets one).
const maxRetryAfter = time.Minute

// newHTTPClient returns the delivery client: no redirects (a 3xx comes back as is and is a
// failure), no proxy, no cookie jar. Each attempt's timeout comes from its context.
func newHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:   true,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// sender POSTs one signed message, retrying inside the call.
type sender struct {
	client      *http.Client
	timeout     time.Duration
	maxAttempts int
	userAgent   string
	now         func() time.Time
	sleep       func(context.Context, time.Duration) error
}

type message struct {
	endpoint *Endpoint
	id       string
	body     []byte
}

// outcome is the last attempt's status (0 without a response) or error.
type outcome struct {
	status        int
	err           error
	location      string // Location header
	retryAfter    time.Duration
	hasRetryAfter bool // the response had a valid Retry-After
	attempts      int
	at            time.Time // when the last attempt ended
	note          string    // why retries stopped early
}

func (o outcome) ok() bool { return o.err == nil && o.status >= 200 && o.status < 300 }

// send POSTs m up to maxAttempts times. Connection errors, timeouts, 408, 425, 429 and 5xx
// are retried after 1s, then 2s (doubling), or after Retry-After, if the wait ends before
// ctx's deadline. Any other status ends the call.
func (s *sender) send(ctx context.Context, m message, maxAttempts int) outcome {
	wait := time.Second
	for attempt := 1; ; attempt++ {
		o := s.attempt(ctx, m)
		o.attempts, o.at = attempt, s.now()
		if o.ok() || !retryable(ctx, o) || attempt >= maxAttempts {
			return o
		}
		next := wait
		if o.hasRetryAfter {
			next = o.retryAfter
		}
		deadline, hasDeadline := ctx.Deadline()
		if !hasDeadline {
			next = min(next, maxRetryAfter)
		} else if time.Until(deadline) <= next {
			o.note = fmt.Sprintf("no time left before the call's deadline to retry after %s", next)
			return o
		}
		if s.sleep(ctx, next) != nil {
			return o
		}
		wait *= 2
	}
}

// attempt makes one POST, signed with a fresh timestamp.
func (s *sender) attempt(ctx context.Context, m message) outcome {
	actx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(actx, http.MethodPost, m.endpoint.URL.String(), bytes.NewReader(m.body))
	if err != nil {
		return outcome{err: errors.New("could not build the request")}
	}
	ts := s.now().Unix()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", s.userAgent)
	req.Header.Set("webhook-id", m.id)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("webhook-signature", sign(m.endpoint.Secret, m.id, ts, m.body))
	resp, err := s.client.Do(req)
	if err != nil {
		return outcome{err: describeError(ctx, err, s.timeout)}
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // lets the connection be reused
	o := outcome{status: resp.StatusCode, location: resp.Header.Get("Location")}
	o.retryAfter, o.hasRetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), s.now())
	return o
}

// describeError drops the request URL from a client error: it may hold a credential
// resolved from ${env:}.
func describeError(ctx context.Context, err error, timeout time.Duration) error {
	var ue *url.Error
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return errors.New("the call's deadline passed")
	case ctx.Err() != nil:
		return errors.New("the call was cancelled")
	case errors.As(err, &ue) && ue.Timeout():
		return fmt.Errorf("no response within %s", timeout)
	case errors.As(err, &ue):
		return ue.Err
	}
	return err
}

func retryable(ctx context.Context, o outcome) bool {
	switch {
	case ctx.Err() != nil:
		return false
	case o.err != nil:
		return true
	}
	switch o.status {
	case http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests:
		return true
	}
	return o.status >= 500
}

// parseRetryAfter reads a Retry-After header: delay seconds or an HTTP date.
func parseRetryAfter(v string, now time.Time) (time.Duration, bool) {
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return time.Duration(n) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0), true
	}
	return 0, false
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
