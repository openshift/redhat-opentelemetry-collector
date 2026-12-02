// SPDX-License-Identifier: Apache-2.0

package k8sauthextension // import "github.com/openshift/redhat-opentelemetry-collector/extension/k8sauthextension"

import (
	"context"
	"errors"
	"fmt"

	"go.uber.org/zap"
)

// The reasons a lookup gives no answer besides a failed API call. None of them
// reaches the sender: the caller turns every one of them into one of the fixed
// sender errors.
var (
	// errRequestGone means the request ended while it waited for a review. The
	// review itself keeps running for the other requests that wait for it.
	errRequestGone = errors.New("the request ended while the review was running")
	// errShuttingDown means the extension was shut down while the request
	// waited for a review.
	errShuttingDown = errors.New("the authenticator is shutting down")
)

// reviewKind names what a lookup asks the API server about. It is a fixed
// string, and it is the review attribute of the cache and API call metrics.
type reviewKind string

const (
	tokenReviewKind  reviewKind = "token"
	accessReviewKind reviewKind = "access"
)

// reviewRequest is one lookup: the answer to take from the cache, and the
// review to run when the cache holds none.
type reviewRequest struct {
	// kind names the review this lookup is about.
	kind reviewKind
	// key identifies the answer in the cache and the review in flight.
	key cacheKey
	// run asks the API server. It returns the answer to cache and whether that
	// answer lets the request through, or an error, which is no answer at all.
	//
	// Its context is the context of the extension with the review timeout, not
	// the context of a request: the review is shared, so it must not end with
	// the request that happened to start it.
	run func(ctx context.Context) (value any, positive bool, err error)
}

// lookup returns the answer of the API server about one review: the cached one
// while it counts, and a fresh one otherwise. Requests that ask the same
// question while a review runs share it and get the same answer, so a burst of
// identical requests costs one API call.
func (a *k8sAuth) lookup(ctx context.Context, st *state, req reviewRequest) (any, error) {
	if value, ok := st.cache.get(req.key); ok {
		a.telemetry.ExtensionK8sAuthCacheHits.Add(ctx, 1, a.measurements.forReview(req.kind))

		return value, nil
	}
	// This is the one look of a lookup that is counted: the look inside a shared
	// review belongs to the same lookup and is not counted again.
	a.telemetry.ExtensionK8sAuthCacheMisses.Add(ctx, 1, a.measurements.forReview(req.kind))

	// The review runs in a goroutine of the group, with the context of the
	// extension, so that it outlives a request that gives up while others still
	// wait for its answer.
	results := st.flights.DoChan(req.key.flight(), func() (any, error) {
		return a.review(st, req)
	})

	select {
	case result := <-results:
		return result.Val, result.Err
	case <-ctx.Done():
		// The sender is gone, or the receiver gave up on the request.
		return nil, fmt.Errorf("%w: %w", errRequestGone, ctx.Err())
	case <-st.ctx.Done():
		// Shutdown. The review ends with the context of the extension, and this
		// request does not wait for that.
		return nil, errShuttingDown
	}
}

// review asks the API server once for every request that waits for the same
// answer. It runs in a goroutine of the singleflight group, so nothing in it
// belongs to one request.
func (a *k8sAuth) review(st *state, req reviewRequest) (any, error) {
	// Another review of the same key may have stored its answer between the
	// look in lookup and the start of this goroutine. That look and this one
	// are the same lookup, which lookup already counted.
	if value, ok := st.cache.get(req.key); ok {
		return value, nil
	}

	// The limit counts the reviews the extension starts, over both kinds of
	// review and every sender. A request over it is rejected at once and never
	// queued, and nothing is stored: a rejected review is no answer about the
	// sender, so the next request asks again.
	if !st.limiter.AllowN(st.now(), 1) {
		return nil, errLimited
	}

	// The timeout bounds the API call. It hangs on the context of the
	// extension, so the call also ends when the extension shuts down.
	ctx, cancel := context.WithTimeout(st.ctx, a.cfg.Limits.ReviewTimeout)
	defer cancel()

	// The call is timed with the clock of the extension, around the call alone:
	// a cache hit and a review the limiter refused are no API call and are
	// timed nowhere, while a call that failed, timed out or panicked took as
	// long as it took and is timed here. A shared review is one call and one
	// measurement, however many requests wait for it.
	started := st.now()
	value, positive, err := a.runReview(ctx, req)
	a.telemetry.ExtensionK8sAuthAPICallDuration.Record(
		ctx, st.now().Sub(started).Seconds(), a.measurements.forReview(req.kind))
	if err != nil {
		// A failed call, a timeout, a shutdown and a panic leave the cache as
		// it is.
		return nil, err
	}

	st.cache.put(req.key, value, positive)

	return value, nil
}

// runReview asks the API server and turns a panic of the review into an error.
//
// A panic must not leave this goroutine: singleflight hands a panic of a shared
// call on to a goroutine of its own and takes the whole collector down with it.
// The request fails closed instead, and nothing is cached. The text of the
// error goes to the caller, which logs it like any other detail of a failed
// review, with the token removed.
//
// The stack is logged here, once per review however many requests waited for
// it, and at Error: the rejection lines of those requests are all that would
// otherwise be left of a bug in the extension. The value the review panicked
// with is not logged: it can hold text of the request, and the rejection lines
// already carry it redacted.
func (a *k8sAuth) runReview(ctx context.Context, req reviewRequest) (value any, positive bool, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			a.logger.Error(panickedMessage,
				zap.String(reviewAttribute, string(req.kind)),
				zap.Stack("stack"),
			)

			value, positive, err = nil, false, panicError(recovered)
		}
	}()

	return req.run(ctx)
}

// panicError describes what a review panicked with. A panic carries any value,
// so only an error and a string are used as a text; anything else is named by
// its type alone.
func panicError(recovered any) error {
	switch value := recovered.(type) {
	case error:
		return fmt.Errorf("the review panicked: %w", value)
	case string:
		return fmt.Errorf("the review panicked: %s", value)
	default:
		return fmt.Errorf("the review panicked with a %T", value)
	}
}

// reviewedAs returns the answer of a lookup as the result of its kind. The kind
// is part of the cache key, so an answer of another type cannot happen; it is
// checked rather than asserted, so that a mistake in a later change cannot
// panic while a request is served.
func reviewedAs[T any](value any) (T, error) {
	result, ok := value.(T)
	if !ok {
		var zero T

		return zero, fmt.Errorf("the review answered with a %T", value)
	}

	return result, nil
}
