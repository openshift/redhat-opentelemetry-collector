// SPDX-License-Identifier: Apache-2.0

package k8sauthextension

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

// authenticatedStatus is what the API server says about the token of these
// tests: it belongs to the user every access review then asks about.
func authenticatedStatus() authenticationv1.TokenReviewStatus {
	return authenticationv1.TokenReviewStatus{Authenticated: true, User: authorizedUser}
}

// accessGroup is the group the API server of accessReviewForGroup asks for.
const accessGroup = "writers"

// accessReviewForGroup answers every access review whose spec carries group
// with an allowed decision and every other one with a denial, which is how a
// RoleBinding of a group behaves.
func accessReviewForGroup(group string) k8stesting.ReactionFunc {
	return func(action k8stesting.Action) (bool, runtime.Object, error) {
		create, ok := action.(k8stesting.CreateAction)
		if !ok {
			return true, nil, errors.New("not a create action")
		}
		review, ok := create.GetObject().(*authorizationv1.SubjectAccessReview)
		if !ok {
			return true, nil, errors.New("not an access review")
		}

		answer := review.DeepCopy()
		if slices.Contains(review.Spec.Groups, group) {
			answer.Status = authorizationv1.SubjectAccessReviewStatus{Allowed: true}
		} else {
			answer.Status = authorizationv1.SubjectAccessReviewStatus{
				Denied: true,
				Reason: "no RoleBinding for a user outside " + group,
			}
		}

		return true, answer, nil
	}
}

// fixedDestination is the destination of the access tests that do not take it
// from a header.
func fixedDestination() ResourceAttributesConfig {
	return accessAttributesConfig(ResourceAttributesConfig{Namespace: "team-a", Name: "gateway"})
}

func TestAuthenticateUsesCache(t *testing.T) {
	t.Parallel()

	t.Run("a valid token is reviewed once per ttl", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
		a, logs := newTestAuthClock(t, baseConfig(), kubeClient, clock)

		for range 2 {
			_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
			require.NoError(t, err)
		}
		require.Len(t, tokenReviewSpecs(t, kubeClient), 1, "the second request used the cached answer")

		clock.advance(30 * time.Second)
		_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		require.NoError(t, err)
		require.Len(t, tokenReviewSpecs(t, kubeClient), 2, "the token is reviewed again once ttl ended")
		require.Empty(t, logs.All())
	})

	t.Run("a rejected token is reviewed once per failure_ttl", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		kubeClient := newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
			Authenticated: false,
			Error:         "unknown token",
		}))
		a, logs := newTestAuthClock(t, baseConfig(), kubeClient, clock)

		for range 2 {
			_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
			requireSenderError(t, err, errUnauthenticated)
		}
		require.Len(t, tokenReviewSpecs(t, kubeClient), 1, "the rejection is cached")
		require.Len(t, logs.All(), 2, "every rejected request is logged, cached or not")

		clock.advance(10 * time.Second)
		_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		requireSenderError(t, err, errUnauthenticated)
		require.Len(t, tokenReviewSpecs(t, kubeClient), 2,
			"the token is reviewed again once failure_ttl ended")
		require.Len(t, logs.All(), 3)
	})

	t.Run("a failed review is not cached", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		kubeClient := newFakeClient(failingReactor(errors.New("connection refused")))
		a, _ := newTestAuthClock(t, baseConfig(), kubeClient, clock)

		for range 2 {
			_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
			requireSenderError(t, err, errUnavailable)
		}
		require.Len(t, tokenReviewSpecs(t, kubeClient), 2, "an error is no answer and is not cached")
	})

	t.Run("a cached token is accepted while the API fails, until ttl ends", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		kubeClient := newFakeClient(reactorOnce(
			tokenReviewReactor(authenticatedStatus()),
			failingReactor(errors.New("connection refused")),
		))
		a, _ := newTestAuthClock(t, baseConfig(), kubeClient, clock)

		_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		require.NoError(t, err)

		clock.advance(30*time.Second - time.Nanosecond)
		_, err = a.Authenticate(requestContext(t), bearerHeader(testToken))
		require.NoError(t, err, "the cached answer carries the request while the API server is down")
		require.Len(t, tokenReviewSpecs(t, kubeClient), 1)

		clock.advance(time.Nanosecond)
		_, err = a.Authenticate(requestContext(t), bearerHeader(testToken))
		requireSenderError(t, err, errUnavailable, "once the answer expired the request fails closed")
		require.Len(t, tokenReviewSpecs(t, kubeClient), 2)
	})

	t.Run("an allowed access decision is cached per token and destination", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		cfg := authzConfig(accessAttributesConfig(ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}))
		kubeClient := authzClient(allowAccess())
		a, logs := newTestAuthClock(t, cfg, kubeClient, clock)

		first := bearerHeader(testToken)
		first["x-tenant"] = []string{"team-a"}
		for range 2 {
			_, err := a.Authenticate(requestContext(t), first)
			require.NoError(t, err)
		}
		require.Len(t, tokenReviewSpecs(t, kubeClient), 1)
		require.Len(t, accessReviewSpecs(t, kubeClient), 1, "the decision is cached")

		second := bearerHeader(testToken)
		second["x-tenant"] = []string{"team-b"}
		_, err := a.Authenticate(requestContext(t), second)
		require.NoError(t, err)
		require.Len(t, tokenReviewSpecs(t, kubeClient), 1, "the same token needs no second token review")
		require.Len(t, accessReviewSpecs(t, kubeClient), 2, "another destination is another decision")

		other := bearerHeader("other-token")
		other["x-tenant"] = []string{"team-a"}
		_, err = a.Authenticate(requestContext(t), other)
		require.NoError(t, err)
		require.Len(t, tokenReviewSpecs(t, kubeClient), 2)
		require.Len(t, accessReviewSpecs(t, kubeClient), 3, "another token is another decision")

		clock.advance(30 * time.Second)
		_, err = a.Authenticate(requestContext(t), first)
		require.NoError(t, err)
		require.Len(t, accessReviewSpecs(t, kubeClient), 4, "the decision is asked again once ttl ended")
		require.Empty(t, logs.All())
	})

	t.Run("a denied access decision is cached with failure_ttl", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		kubeClient := authzClient(accessReviewReactor(authorizationv1.SubjectAccessReviewStatus{
			Denied: true,
			Reason: "no RoleBinding for this user",
		}))
		a, logs := newTestAuthClock(t, authzConfig(fixedDestination()), kubeClient, clock)

		for range 2 {
			_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
			requireSenderError(t, err, errDenied)
		}
		require.Len(t, accessReviewSpecs(t, kubeClient), 1, "the denial is cached")
		require.Len(t, logs.All(), 2, "every rejected request is logged, cached or not")
		require.Equal(t, "no RoleBinding for this user", logs.All()[1].ContextMap()["error"],
			"the cached denial carries what the API server said")

		clock.advance(10 * time.Second)
		_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		requireSenderError(t, err, errDenied)
		require.Len(t, accessReviewSpecs(t, kubeClient), 2,
			"the decision is asked again once failure_ttl ended")
		require.Len(t, tokenReviewSpecs(t, kubeClient), 1, "the token answer is still cached")
	})

	// An access decision is made for the identity a token had when it was
	// reviewed. A user whose groups change gets a new identity, and the
	// decisions of the old one must not carry it: they can live longer than the
	// answer about the token, because they were made later.
	t.Run("an access decision does not outlive the identity it was made for", func(t *testing.T) {
		t.Parallel()

		inGroup := authorizedUser.DeepCopy()
		inGroup.Groups = append([]string{accessGroup}, inGroup.Groups...)

		clock := newFakeClock()
		kubeClient := withAccessReviews(newFakeClient(reactorOnce(
			// The first review of the token finds the user in the group the
			// destination needs, every later one finds it removed.
			tokenReviewReactor(authenticationv1.TokenReviewStatus{Authenticated: true, User: *inGroup}),
			tokenReviewReactor(authenticationv1.TokenReviewStatus{Authenticated: true, User: authorizedUser}),
		)), accessReviewForGroup(accessGroup))
		cfg := authzConfig(accessAttributesConfig(ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}))
		a, _ := newTestAuthClock(t, cfg, kubeClient, clock)

		first := bearerHeader(testToken)
		first["x-tenant"] = []string{"team-a"}
		_, err := a.Authenticate(requestContext(t), first)
		require.NoError(t, err, "the user is in the group the destination needs")

		// A second destination is decided one second before the answer about
		// the token expires, so that decision lives longer than the identity.
		second := bearerHeader(testToken)
		second["x-tenant"] = []string{"team-b"}
		clock.advance(29 * time.Second)
		_, err = a.Authenticate(requestContext(t), second)
		require.NoError(t, err)
		require.Len(t, tokenReviewSpecs(t, kubeClient), 1)
		require.Len(t, accessReviewSpecs(t, kubeClient), 2)

		// The answer about the token expires and the API server now returns the
		// user without the group.
		clock.advance(time.Second)
		_, err = a.Authenticate(requestContext(t), second)
		requireSenderError(t, err, errDenied, "the decision of the identity before is not reused")

		specs := accessReviewSpecs(t, kubeClient)
		require.Len(t, specs, 3, "the new identity is asked about again")
		require.NotContains(t, specs[2].Groups, accessGroup,
			"the review asks about the groups the user has now")
		require.Len(t, tokenReviewSpecs(t, kubeClient), 2)
	})

	// A sender can put its own token in a destination header, and the API
	// server can echo that value back, so the text a cache entry holds has the
	// token removed before it is stored.
	t.Run("a cached denial holds no token text", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		cfg := authzConfig(accessAttributesConfig(ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}))
		kubeClient := authzClient(accessReviewReactor(authorizationv1.SubjectAccessReviewStatus{
			Denied: true,
			Reason: "no access to " + testToken,
		}))
		a, _ := newTestAuthClock(t, cfg, kubeClient, clock)

		sources := bearerHeader(testToken)
		sources["x-tenant"] = []string{testToken}

		_, err := a.Authenticate(requestContext(t), sources)
		requireSenderError(t, err, errDenied)

		value, ok := a.state.Load().cache.get(accessKey(testToken, newIdentity(authorizedUser), accessAttributes{namespace: testToken}))
		require.True(t, ok, "the denial is cached")
		result, ok := value.(accessResult)
		require.True(t, ok)
		require.NotContains(t, result.reason, testToken, "the cached text has the token removed")
		require.Contains(t, result.reason, redacted)
	})
}

// requirePanicLog asserts the one line a review that panicked leaves behind:
// the only line the extension logs above Warn. Its fields are the kind of the
// review and the stack of the panic, and nothing else, so the value the review
// panicked with, which can hold text of the request, is not among them.
//
// text is a distinctive text of that value. A value whose text is short, a
// number for example, is given as the empty string instead: a stack is made of
// file paths, line numbers and addresses, so looking for a short text in it
// would one day fail for a reason that is not a leak. The field names are
// asserted exactly, which covers such a value without looking at any text.
func requirePanicLog(t *testing.T, entry observer.LoggedEntry, kind reviewKind, text string) {
	t.Helper()

	require.Equal(t, zap.ErrorLevel, entry.Level)
	require.Equal(t, panickedMessage, entry.Message)

	fields := entry.ContextMap()
	require.Equal(t, []string{reviewAttribute, "stack"}, slices.Sorted(maps.Keys(fields)),
		"the line carries the review and the stack, and nothing else")
	require.Equal(t, string(kind), fields[reviewAttribute])
	stack, ok := fields["stack"].(string)
	require.True(t, ok, "the stack of the panic is a text")
	require.Contains(t, stack, "runReview", "the stack names the review that panicked")

	if text == "" {
		return
	}
	for key, field := range fields {
		value, isText := field.(string)
		require.True(t, isText, "unexpected field value %v", field)
		require.NotContains(t, value, text, "field %q carries the value of the panic", key)
	}
}

// TestReviewPanic pins what a bug in a review costs: the request that ran into
// it, and nothing else. A panic that leaves the goroutine of a shared review
// takes the whole collector down, because singleflight hands it on to a
// goroutine of its own.
func TestReviewPanic(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// value is what the review panics with.
		value any
		// detail is what the rejection line must carry about it.
		detail string
		// text is a distinctive text of the value, which no field of the stack
		// line may carry, or the empty string for a value that has none.
		text string
	}{
		{
			name:   "an error that carries the token",
			value:  errors.New("a bug in the review of " + testToken),
			detail: "the review panicked: a bug in the review of " + redacted,
			text:   "a bug in the review of " + testToken,
		},
		{
			name:   "a text",
			value:  "a bug in the review",
			detail: "the review panicked: a bug in the review",
			text:   "a bug in the review",
		},
		{
			name:   "a value that is neither",
			value:  42,
			detail: "the review panicked with a int",
			// A number is no text to look for in a stack, so this case rests
			// on the field names of the line alone.
			text: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			clock := newFakeClock()
			kubeClient := newFakeClient(reactorOnce(
				panicReactor(tt.value),
				tokenReviewReactor(authenticatedStatus()),
			))
			a, logs := newTestAuthClock(t, baseConfig(), kubeClient, clock)

			_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
			requireSenderError(t, err, errUnavailable, "a review that panicked fails closed")

			entries := logs.All()
			require.Len(t, entries, 2, "the stack of the panic and the rejection of the request")
			requirePanicLog(t, entries[0], tokenReviewKind, tt.text)

			fields := entries[1].ContextMap()
			require.Equal(t, zap.WarnLevel, entries[1].Level)
			require.Equal(t, "error", fields["outcome"])
			require.Equal(t, "token review failed", fields["reason"])
			require.Equal(t, tt.detail, fields["error"])
			for key, value := range fields {
				text, ok := value.(string)
				require.True(t, ok, "unexpected field value %v", value)
				require.NotContains(t, text, testToken, "field %q carries the token", key)
			}

			// Nothing was cached, and the extension serves the next request.
			_, err = a.Authenticate(requestContext(t), bearerHeader(testToken))
			require.NoError(t, err)
			require.Len(t, tokenReviewSpecs(t, kubeClient), 2)
			require.Len(t, logs.All(), 2)
		})
	}
}

// TestSharedReviewPanicLogsOnce pins that the stack of a panic is logged once
// per review, however many requests waited for it, while each of those
// requests is rejected and logged on its own.
func TestSharedReviewPanicLogsOnce(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const callers = 5

		gate := newReviewGate()
		kubeClient := newFakeClient(panicReactor("a bug in the review of " + testToken))
		a, logs := newTestAuth(t, baseConfig(), gateReviews(kubeClient, gate, nil))

		var wg sync.WaitGroup
		errs := make([]error, callers)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()

				_, errs[i] = a.Authenticate(requestContext(t), bearerHeader(testToken))
			}()
		}

		synctest.Wait()
		require.Len(t, gate.started(), 1, "one review serves every caller")

		gate.open()
		wg.Wait()

		for _, err := range errs {
			requireSenderError(t, err, errUnavailable)
		}

		entries := logs.All()
		require.Len(t, entries, callers+1)
		requirePanicLog(t, entries[0], tokenReviewKind, "a bug in the review of "+testToken)
		for _, entry := range entries[1:] {
			require.Equal(t, zap.WarnLevel, entry.Level)
			require.Equal(t, "token review failed", entry.ContextMap()["reason"])
		}
	})
}

func TestRateLimit(t *testing.T) {
	t.Parallel()

	t.Run("a request over the limit is rejected without an API call", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		cfg := baseConfig()
		cfg.Limits.ReviewsPerSecond = 1
		cfg.Limits.Burst = 2
		kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
		a, logs := newTestAuthClock(t, cfg, kubeClient, clock)

		// Three senders with their own token arrive at the same instant.
		for _, token := range []string{"token-a", "token-b"} {
			_, err := a.Authenticate(requestContext(t), bearerHeader(token))
			require.NoError(t, err, "the burst covers the first two reviews")
		}

		_, err := a.Authenticate(requestContext(t), bearerHeader("token-c"))
		requireSenderError(t, err, errLimited, "the third request is rejected at once")
		require.Len(t, tokenReviewSpecs(t, kubeClient), 2, "a limited request makes no API call")

		entries := logs.All()
		require.Len(t, entries, 1)
		fields := entries[0].ContextMap()
		require.Equal(t, "limited", fields["outcome"])
		require.Equal(t, "review rate limit reached", fields["reason"])

		_, err = a.Authenticate(requestContext(t), bearerHeader("token-a"))
		require.NoError(t, err, "a request whose answer is cached is never limited")
		require.Len(t, tokenReviewSpecs(t, kubeClient), 2)

		clock.advance(time.Second)
		_, err = a.Authenticate(requestContext(t), bearerHeader("token-c"))
		require.NoError(t, err)
		require.Len(t, tokenReviewSpecs(t, kubeClient), 3,
			"nothing was stored for the limited request, so it is reviewed once the limiter refilled")
		require.Len(t, logs.All(), 1)
	})

	t.Run("a request limited at the access review keeps its token answer", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		cfg := authzConfig(fixedDestination())
		cfg.Limits.ReviewsPerSecond = 1
		cfg.Limits.Burst = 1
		kubeClient := authzClient(allowAccess())
		a, logs := newTestAuthClock(t, cfg, kubeClient, clock)

		_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		requireSenderError(t, err, errLimited, "the token review used the only review the limiter had")
		require.Len(t, tokenReviewSpecs(t, kubeClient), 1)
		require.Empty(t, accessReviewSpecs(t, kubeClient), "a limited request makes no API call")

		entries := logs.All()
		require.Len(t, entries, 1)
		fields := entries[0].ContextMap()
		require.Equal(t, "limited", fields["outcome"])
		require.Equal(t, "review rate limit reached", fields["reason"])
		require.Equal(t, "system:serviceaccount:team-a:agent", fields["user"],
			"the token was reviewed, so the rejection names the user")
		require.Equal(t, "team-a", fields["namespace"], "and the destination of the request")

		clock.advance(time.Second)
		_, err = a.Authenticate(requestContext(t), bearerHeader(testToken))
		require.NoError(t, err)
		require.Len(t, tokenReviewSpecs(t, kubeClient), 1, "the token answer stayed cached")
		require.Len(t, accessReviewSpecs(t, kubeClient), 1)
		require.Len(t, logs.All(), 1)
	})
}

func TestSharedReview(t *testing.T) {
	t.Parallel()

	t.Run("one token review serves every caller", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			gate := newReviewGate()
			kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
			a, logs := newTestAuth(t, baseConfig(), gateReviews(kubeClient, gate, nil))

			var wg sync.WaitGroup
			errs := make([]error, 20)
			for i := range errs {
				wg.Add(1)
				go func() {
					defer wg.Done()

					_, errs[i] = a.Authenticate(requestContext(t), bearerHeader(testToken))
				}()
			}

			// Every caller waits for the one review that is running now.
			synctest.Wait()
			require.Len(t, gate.started(), 1, "one review is started for every caller")

			gate.open()
			wg.Wait()

			for _, err := range errs {
				require.NoError(t, err)
			}
			require.Len(t, tokenReviewSpecs(t, kubeClient), 1)
			require.Empty(t, logs.All())
		})
	})

	t.Run("one rejected review rejects every caller", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			gate := newReviewGate()
			kubeClient := newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
				Authenticated: false,
				Error:         "unknown token",
			}))
			a, logs := newTestAuth(t, baseConfig(), gateReviews(kubeClient, gate, nil))

			var wg sync.WaitGroup
			errs := make([]error, 20)
			for i := range errs {
				wg.Add(1)
				go func() {
					defer wg.Done()

					_, errs[i] = a.Authenticate(requestContext(t), bearerHeader(testToken))
				}()
			}

			synctest.Wait()
			require.Len(t, gate.started(), 1)

			gate.open()
			wg.Wait()

			for _, err := range errs {
				requireSenderError(t, err, errUnauthenticated)
			}
			require.Len(t, tokenReviewSpecs(t, kubeClient), 1)
			require.Len(t, logs.All(), len(errs),
				"one line is logged per rejected request, not per review")
		})
	})

	t.Run("the review survives the caller that started it", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			gate := newReviewGate()
			kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
			a, logs := newTestAuth(t, baseConfig(), gateReviews(kubeClient, gate, nil))

			firstCtx, cancelFirst := context.WithCancel(requestContext(t))
			defer cancelFirst()
			firstErr := make(chan error, 1)
			go func() {
				_, err := a.Authenticate(firstCtx, bearerHeader(testToken))
				firstErr <- err
			}()

			synctest.Wait()
			started := gate.started()
			require.Len(t, started, 1)
			reviewCtx := started[0]

			secondErr := make(chan error, 1)
			go func() {
				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				secondErr <- err
			}()

			synctest.Wait()
			require.Empty(t, gate.started(), "the second caller joined the review that is running")

			cancelFirst()
			requireSenderError(t, <-firstErr, errUnavailable, "the caller that gave up is rejected")
			synctest.Wait()
			require.NoError(t, reviewCtx.Err(),
				"the review does not end with the caller that started it")

			gate.open()
			require.NoError(t, <-secondErr, "the other caller gets the answer of the shared review")
			require.Len(t, tokenReviewSpecs(t, kubeClient), 1)

			entries := logs.All()
			require.Len(t, entries, 1, "only the caller that gave up is logged")
			fields := entries[0].ContextMap()
			require.Equal(t, "error", fields["outcome"])
			require.Equal(t, "request cancelled", fields["reason"])
		})
	})

	t.Run("callers with the same destination share the access review", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			gate := newReviewGate()
			kubeClient := authzClient(allowAccess())
			cfg := authzConfig(accessAttributesConfig(ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}))
			a, logs := newTestAuth(t, cfg, gateReviews(kubeClient, nil, gate))

			sources := bearerHeader(testToken)
			sources["x-tenant"] = []string{"team-a"}

			first := make(chan error, 1)
			go func() {
				_, err := a.Authenticate(requestContext(t), sources)
				first <- err
			}()

			synctest.Wait()
			require.Len(t, gate.started(), 1, "the first caller is in its access review")

			second := make(chan error, 1)
			go func() {
				_, err := a.Authenticate(requestContext(t), sources)
				second <- err
			}()

			synctest.Wait()
			require.Empty(t, gate.started(), "the second caller joined the access review")

			gate.open()
			require.NoError(t, <-first)
			require.NoError(t, <-second)
			require.Len(t, tokenReviewSpecs(t, kubeClient), 1,
				"the second caller used the cached token answer")
			require.Len(t, accessReviewSpecs(t, kubeClient), 1)
			require.Empty(t, logs.All())
		})
	})

	t.Run("the access review survives the caller that started it", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			gate := newReviewGate()
			kubeClient := authzClient(allowAccess())
			cfg := authzConfig(accessAttributesConfig(ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}))
			a, logs := newTestAuth(t, cfg, gateReviews(kubeClient, nil, gate))

			sources := bearerHeader(testToken)
			sources["x-tenant"] = []string{"team-a"}

			firstCtx, cancelFirst := context.WithCancel(requestContext(t))
			defer cancelFirst()
			firstErr := make(chan error, 1)
			go func() {
				_, err := a.Authenticate(firstCtx, sources)
				firstErr <- err
			}()

			synctest.Wait()
			started := gate.started()
			require.Len(t, started, 1)
			reviewCtx := started[0]

			secondErr := make(chan error, 1)
			go func() {
				_, err := a.Authenticate(requestContext(t), sources)
				secondErr <- err
			}()

			synctest.Wait()
			require.Empty(t, gate.started(), "the second caller joined the access review")

			cancelFirst()
			requireSenderError(t, <-firstErr, errUnavailable, "the caller that gave up is rejected")
			synctest.Wait()
			require.NoError(t, reviewCtx.Err(),
				"the access review does not end with the caller that started it")

			gate.open()
			require.NoError(t, <-secondErr, "the other caller gets the decision of the shared review")
			require.Len(t, tokenReviewSpecs(t, kubeClient), 1)
			require.Len(t, accessReviewSpecs(t, kubeClient), 1)

			entries := logs.All()
			require.Len(t, entries, 1, "only the caller that gave up is logged")
			fields := entries[0].ContextMap()
			require.Equal(t, "error", fields["outcome"])
			require.Equal(t, "request cancelled", fields["reason"])
			require.Equal(t, "system:serviceaccount:team-a:agent", fields["user"],
				"the token was reviewed, so the rejection names the user")
			require.Equal(t, "team-a", fields["namespace"], "and the destination of the request")
		})
	})

	t.Run("callers with another destination get their own access review", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			gate := newReviewGate()
			kubeClient := authzClient(allowAccess())
			cfg := authzConfig(accessAttributesConfig(ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}))
			a, _ := newTestAuth(t, cfg, gateReviews(kubeClient, nil, gate))

			results := make(chan error, 2)
			for _, namespace := range []string{"team-a", "team-b"} {
				sources := bearerHeader(testToken)
				sources["x-tenant"] = []string{namespace}
				go func() {
					_, err := a.Authenticate(requestContext(t), sources)
					results <- err
				}()

				// The second caller starts once the first one is in its review,
				// so that it finds the token answer cached.
				synctest.Wait()
			}

			require.Len(t, gate.started(), 2, "two destinations are two reviews")

			gate.open()
			require.NoError(t, <-results)
			require.NoError(t, <-results)
			require.Len(t, tokenReviewSpecs(t, kubeClient), 1)
			require.Len(t, accessReviewSpecs(t, kubeClient), 2)
		})
	})
}

func TestReviewTimeout(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		// The gate is never opened: the review ends with its own timeout, as it
		// does when the API server does not answer.
		gate := newReviewGate()
		kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
		a, logs := newTestAuth(t, baseConfig(), gateReviews(kubeClient, gate, nil))

		start := time.Now()
		_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		requireSenderError(t, err, errUnavailable, "a review that does not answer fails closed")
		require.Equal(t, 5*time.Second, time.Since(start), "the review ends after review_timeout")

		started := gate.started()
		require.Len(t, started, 1)
		deadline, ok := started[0].Deadline()
		require.True(t, ok, "the review call carries the timeout")
		require.Equal(t, 5*time.Second, deadline.Sub(start))

		_, err = a.Authenticate(requestContext(t), bearerHeader(testToken))
		requireSenderError(t, err, errUnavailable)
		require.Len(t, gate.started(), 1,
			"a review that timed out is no answer, so the next request asks again")

		entries := logs.All()
		require.Len(t, entries, 2)
		for _, entry := range entries {
			fields := entry.ContextMap()
			require.Equal(t, "error", fields["outcome"])
			require.Equal(t, "token review failed", fields["reason"])
		}
	})
}
