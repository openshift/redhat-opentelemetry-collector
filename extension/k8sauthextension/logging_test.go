// SPDX-License-Identifier: Apache-2.0

package k8sauthextension

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/client"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/client-go/kubernetes"
	k8stesting "k8s.io/client-go/testing"
)

// startLogged starts an extension with cfg and returns the one line it logged.
func startLogged(t *testing.T, cfg *Config) observer.LoggedEntry {
	t.Helper()

	core, logs := observer.New(zap.DebugLevel)
	a := newTestExtension(t, cfg, zap.New(core))
	a.newClient = func(*Config) (kubernetes.Interface, error) {
		return newFakeClient(tokenReviewReactor(authenticatedStatus())), nil
	}
	require.NoError(t, a.Start(t.Context(), componenttest.NewNopHost()))
	t.Cleanup(func() {
		require.NoError(t, a.Shutdown(context.Background()))
	})

	entries := logs.All()
	require.Len(t, entries, 1, "a started extension logs one line")

	return entries[0]
}

// TestStartupLog pins the line that says what the extension does with the
// requests it will get. An operator reads it to see whether the access check is
// on: the API server of an operator-managed collector drops an authorization
// key that has no value, so a configuration that was meant to authorize can
// arrive as authentication alone.
func TestStartupLog(t *testing.T) {
	t.Parallel()

	// requireLimits asserts the part of the line that is the same in every mode.
	requireLimits := func(t *testing.T, fields map[string]any) {
		t.Helper()

		require.Equal(t, 30*time.Second, fields["cache_ttl"])
		require.Equal(t, 10*time.Second, fields["cache_failure_ttl"])
		require.Equal(t, int64(10000), fields["cache_max_entries"])
		require.Equal(t, 50.0, fields["reviews_per_second"])
		require.Equal(t, int64(100), fields["burst"])
		require.Equal(t, 5*time.Second, fields["review_timeout"])
	}

	t.Run("authentication only", func(t *testing.T) {
		t.Parallel()

		entry := startLogged(t, baseConfig())
		require.Equal(t, zap.InfoLevel, entry.Level)
		require.Equal(t, "k8s_auth started", entry.Message)

		fields := entry.ContextMap()
		require.Equal(t, "authentication", fields["mode"])
		requireLimits(t, fields)
		for _, key := range []string{
			"audiences", "access_group", "access_resource", "access_verb",
			"access_namespace", "access_namespace_from_header", "access_name", "access_name_from_header",
		} {
			require.NotContains(t, fields, key, "without the access check nothing of it is logged")
		}
	})

	t.Run("the access check with a fixed destination", func(t *testing.T) {
		t.Parallel()

		entry := startLogged(t, authzConfig(fixedDestination()))
		require.Equal(t, zap.InfoLevel, entry.Level)

		fields := entry.ContextMap()
		require.Equal(t, "authentication and access check", fields["mode"])
		require.Equal(t, "telemetry.opentelemetry.io", fields["access_group"])
		require.Equal(t, "traces", fields["access_resource"])
		require.Equal(t, "create", fields["access_verb"])
		require.Equal(t, "team-a", fields["access_namespace"])
		require.Equal(t, "gateway", fields["access_name"])
		require.NotContains(t, fields, "access_namespace_from_header")
		require.NotContains(t, fields, "access_name_from_header")
		requireLimits(t, fields)
	})

	t.Run("the access check with destinations from headers", func(t *testing.T) {
		t.Parallel()

		entry := startLogged(t, authzConfig(accessAttributesConfig(ResourceAttributesConfig{
			NamespaceFromHeader: "x-tenant",
			NameFromHeader:      "x-stream",
		})))

		fields := entry.ContextMap()
		require.Equal(t, "authentication and access check", fields["mode"])
		require.Equal(t, "x-tenant", fields["access_namespace_from_header"])
		require.Equal(t, "x-stream", fields["access_name_from_header"])
		require.NotContains(t, fields, "access_namespace", "the sender names it, the configuration does not")
		require.NotContains(t, fields, "access_name")
	})

	t.Run("an access check in the core API group", func(t *testing.T) {
		t.Parallel()

		entry := startLogged(t, authzConfig(ResourceAttributesConfig{
			Resource: "pods",
			Verb:     "create",
		}))

		fields := entry.ContextMap()
		require.Equal(t, "pods", fields["access_resource"])
		require.NotContains(t, fields, "access_group", "an empty group is the core group and is left out")
	})

	t.Run("the configured audiences", func(t *testing.T) {
		t.Parallel()

		entry := startLogged(t, audienceConfig("otel-gateway", "other"))
		require.Equal(t, []any{"otel-gateway", "other"}, entry.ContextMap()["audiences"])
	})
}

// TestRejectionLog pins the one line a rejected request leaves behind. The
// outcome is part of the message, so that the log sampler of the collector,
// which keys on the level and the message, cannot hide a rare outcome behind a
// flood of another.
func TestRejectionLog(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		outcome outcome
		reason  string
		// user is the authenticated user the line names. It is empty for a
		// rejection where the extension knows no user yet.
		user string
		// run drives Authenticate the way the case happens and returns the logs
		// of the extension.
		run func(t *testing.T) *observer.ObservedLogs
	}{
		{
			name:    "no bearer token",
			outcome: outcomeUnauthenticated,
			reason:  reasonNoBearerToken,
			run: func(t *testing.T) *observer.ObservedLogs {
				a, logs := newTestAuth(t, baseConfig(), newFakeClient(tokenReviewReactor(authenticatedStatus())))

				_, err := a.Authenticate(requestContext(t), map[string][]string{})
				requireSenderError(t, err, errUnauthenticated)

				return logs
			},
		},
		{
			name:    "the API server did not accept the token",
			outcome: outcomeUnauthenticated,
			reason:  reasonNotAuthenticated,
			run: func(t *testing.T) *observer.ObservedLogs {
				a, logs := newTestAuth(t, baseConfig(), newFakeClient(tokenReviewReactor(
					authenticationv1.TokenReviewStatus{Error: "unknown token"})))

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, errUnauthenticated)

				return logs
			},
		},
		{
			name:    "the token belongs to another audience",
			outcome: outcomeUnauthenticated,
			reason:  reasonWrongAudience,
			user:    authorizedUser.Username,
			run: func(t *testing.T) *observer.ObservedLogs {
				a, logs := newTestAuth(t, audienceConfig("otel-gateway"), newFakeClient(tokenReviewReactor(
					authenticationv1.TokenReviewStatus{
						Authenticated: true,
						User:          authorizedUser,
						Audiences:     []string{"other"},
					})))

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, errUnauthenticated)

				return logs
			},
		},
		{
			name:    "the token review call fails",
			outcome: outcomeError,
			reason:  reasonReviewFailed,
			run: func(t *testing.T) *observer.ObservedLogs {
				a, logs := newTestAuth(t, baseConfig(), newFakeClient(failingReactor(errors.New("connection refused"))))

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, errUnavailable)

				return logs
			},
		},
		{
			// The service account of the collector may not create token
			// reviews, which is the likeliest mistake of a first deployment and
			// has a reason of its own.
			name:    "the token review is forbidden",
			outcome: outcomeError,
			reason:  reasonReviewForbidden,
			run: func(t *testing.T) *observer.ObservedLogs {
				a, logs := newTestAuth(t, baseConfig(),
					newFakeClient(forbiddenReactor(tokenReviewResource, "no RBAC for the collector")))

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, errUnavailable)

				return logs
			},
		},
		{
			name:    "the access review is forbidden",
			outcome: outcomeError,
			reason:  reasonAccessReviewForbidden,
			user:    authorizedUser.Username,
			run: func(t *testing.T) *observer.ObservedLogs {
				a, logs, _ := newTestAuthz(t, ResourceAttributesConfig{Namespace: "team-a"},
					forbiddenReactor(accessReviewResource, "no RBAC for the collector"))

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, errUnavailable)

				return logs
			},
		},
		{
			name:    "the access check denies the request",
			outcome: outcomeDenied,
			reason:  reasonAccessDenied,
			user:    authorizedUser.Username,
			run: func(t *testing.T) *observer.ObservedLogs {
				a, logs, _ := newTestAuthz(t, ResourceAttributesConfig{Namespace: "team-a"},
					accessReviewReactor(authorizationv1.SubjectAccessReviewStatus{Denied: true}))

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, errDenied)

				return logs
			},
		},
		{
			name:    "the access review call fails",
			outcome: outcomeError,
			reason:  reasonAccessReviewFailed,
			user:    authorizedUser.Username,
			run: func(t *testing.T) *observer.ObservedLogs {
				a, logs, _ := newTestAuthz(t, ResourceAttributesConfig{Namespace: "team-a"},
					failingReactor(errors.New("connection refused")))

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, errUnavailable)

				return logs
			},
		},
		{
			name:    "the destination header is missing",
			outcome: outcomeDenied,
			reason:  reasonDestinationMissing,
			user:    authorizedUser.Username,
			run: func(t *testing.T) *observer.ObservedLogs {
				a, logs, _ := newTestAuthz(t, ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}, allowAccess())

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, errDestinationMissing)

				return logs
			},
		},
		{
			name:    "the destination header is repeated",
			outcome: outcomeDenied,
			reason:  reasonDestinationRepeated,
			user:    authorizedUser.Username,
			run: func(t *testing.T) *observer.ObservedLogs {
				a, logs, _ := newTestAuthz(t, ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}, allowAccess())

				sources := bearerHeader(testToken)
				sources["x-tenant"] = []string{"team-a", "team-b"}

				_, err := a.Authenticate(requestContext(t), sources)
				requireSenderError(t, err, errDestinationRepeated)

				return logs
			},
		},
		{
			// The authorization header is in no header of the client details,
			// although they are populated: the token came from the URL query.
			name:    "the authorization header is not in the request metadata",
			outcome: outcomeUnauthenticated,
			reason:  reasonTokenNotInMetadata,
			run: func(t *testing.T) *observer.ObservedLogs {
				a, logs := newTestAuth(t, baseConfig(), newFakeClient(tokenReviewReactor(authenticatedStatus())))

				ctx := metadataContext(t, map[string][]string{"host": {"gateway"}})
				_, err := a.Authenticate(ctx, bearerHeader(testToken))
				requireSenderError(t, err, errUnauthenticated)

				return logs
			},
		},
		{
			name:    "the destination header is not in the request metadata",
			outcome: outcomeDenied,
			reason:  reasonDestinationNotInMetadata,
			user:    authorizedUser.Username,
			run: func(t *testing.T) *observer.ObservedLogs {
				a, logs, _ := newTestAuthz(t, ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}, allowAccess())

				sources := bearerHeader(testToken)
				sources["x-tenant"] = []string{"team-beta"}
				ctx := metadataContext(t, map[string][]string{
					"authorization": {"Bearer " + testToken},
				})

				_, err := a.Authenticate(ctx, sources)
				requireSenderError(t, err, errDestinationRepeated)

				return logs
			},
		},
		{
			name:    "the limit of reviews is reached",
			outcome: outcomeLimited,
			reason:  reasonRateLimited,
			user:    authorizedUser.Username,
			run: func(t *testing.T) *observer.ObservedLogs {
				// The clock stands still, so the limiter cannot refill however
				// long the machine takes.
				a, logs := newTestAuthClock(t, withOneReview(authzConfig(fixedDestination())),
					authzClient(allowAccess()), newFakeClock())

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, errLimited, "the token review used the only review there was")

				return logs
			},
		},
		{
			name:    "the extension is not running",
			outcome: outcomeError,
			reason:  reasonNotRunning,
			run: func(t *testing.T) *observer.ObservedLogs {
				core, logs := observer.New(zap.DebugLevel)
				a := newTestExtension(t, baseConfig(), zap.New(core))

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, errUnavailable)

				return logs
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			entries := tt.run(t).All()
			require.Len(t, entries, 1, "one line is logged per rejected request")
			entry := entries[0]
			require.Equal(t, zap.WarnLevel, entry.Level)
			require.Equal(t, "Request rejected: "+string(tt.outcome), entry.Message)

			fields := entry.ContextMap()
			require.Equal(t, string(tt.outcome), fields["outcome"])
			require.Equal(t, tt.reason, fields["reason"])
			require.Equal(t, "10.0.0.1", fields["client_address"], "the line names the sender")
			if tt.user == "" {
				require.NotContains(t, fields, "user", "no user is known for this rejection")

				return
			}
			require.Equal(t, tt.user, fields["user"])
		})
	}

	t.Run("a request without a client address logs none", func(t *testing.T) {
		t.Parallel()

		a, logs := newTestAuth(t, baseConfig(), newFakeClient(tokenReviewReactor(
			authenticationv1.TokenReviewStatus{Error: "unknown token"})))

		// A receiver that does not set the address of the sender leaves the
		// client details without one.
		ctx := client.NewContext(t.Context(), client.Info{})
		_, err := a.Authenticate(ctx, bearerHeader(testToken))
		requireSenderError(t, err, errUnauthenticated)

		entries := logs.All()
		require.Len(t, entries, 1)
		require.NotContains(t, entries[0].ContextMap(), "client_address")
	})
}

// TestForbiddenReviewIsNotCached pins that a review the API server refused is
// no answer about the sender: the next request asks again, as it does for any
// other failed call.
func TestForbiddenReviewIsNotCached(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	kubeClient := newFakeClient(forbiddenReactor(tokenReviewResource, "no RBAC for the collector"))
	a, logs := newTestAuthClock(t, baseConfig(), kubeClient, clock)

	for range 2 {
		_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		requireSenderError(t, err, errUnavailable)
	}
	require.Len(t, tokenReviewSpecs(t, kubeClient), 2, "a forbidden review is not cached")

	entries := logs.All()
	require.Len(t, entries, 2)
	for _, entry := range entries {
		fields := entry.ContextMap()
		require.Equal(t, "error", fields["outcome"])
		require.Equal(t, reasonReviewForbidden, fields["reason"])
		require.Contains(t, fields["error"], "forbidden", "what the API server said is logged")
	}
}

// reservedLogKeys are the keys that a line of a real collector always carries
// for a component's own logger, over and above whatever the component logs
// itself: the keys zap's production JSON encoder writes for every entry
// (level, ts, caller, msg, stacktrace, logger) and the keys the collector's
// telemetry adds to the logger of every component (resource,
// otelcol.component.id, otelcol.component.kind, otelcol.signal; see
// service/telemetry/otelconftelemetry/logger.go and
// internal/telemetry/attribute.go of opentelemetry-collector v0.163.0). A
// field the extension logs under one of these names collides with it in a
// real collector's log line, however that line is encoded, so no field the
// extension logs may be named one of these.
var reservedLogKeys = []string{
	"level", "ts", "caller", "msg", "stacktrace", "logger",
	"resource", "otelcol.component.id", "otelcol.component.kind", "otelcol.signal",
}

// newCollectorLikeLogger returns a JSON logger built the way the collector
// hands one to a component, with every one of reservedLogKeys already a field
// of its own line: a production JSON encoder, a caller and (because every
// line of this test is logged at Info or above) a stacktrace, a name, which
// the encoder writes under "logger", and the resource, the component id and
// the component kind the collector's telemetry adds, plus a made-up
// "otelcol.signal" to cover the one reserved key telemetry does not always
// add. With every reserved key already present once, a field the extension
// logs under one of them becomes a second, duplicate key of the same line,
// which requireLinesHaveNoDuplicateKeys catches.
func newCollectorLikeLogger(buf *bytes.Buffer) *zap.Logger {
	encoderConfig := zap.NewProductionEncoderConfig()
	core := zapcore.NewCore(zapcore.NewJSONEncoder(encoderConfig), zapcore.AddSync(buf), zap.DebugLevel)

	return zap.New(core, zap.AddCaller(), zap.AddStacktrace(zap.InfoLevel)).
		Named("extension/k8sauth").
		With(
			zap.Dict("resource",
				zap.String("service.instance.id", "4c3b5f1e-78b1-4a6b-9c1e-aaaaaaaaaaaa"),
				zap.String("service.name", "otelcol"),
				zap.String("service.version", "0.163.0"),
			),
			zap.String("otelcol.component.id", "k8s_auth"),
			zap.String("otelcol.component.kind", "extension"),
			zap.String("otelcol.signal", "logs"),
		)
}

// requireLinesHaveNoDuplicateKeys requires every line of data, which is the
// JSON a collector-like logger wrote for one or more log entries, to decode
// as exactly one JSON value whose objects, at any depth, have no key twice,
// and it requires every one of reservedLogKeys to be among the top-level
// keys of every line: that is what proves a line was really built with every
// reserved key already present (see newCollectorLikeLogger), so that a field
// the extension logs under one of them is a real, provable collision and not
// merely absent from this particular fixture.
//
// encoding/json's Unmarshal into a map silently keeps only the last of a
// repeated key, which is why a test that reads a line that way would never
// see the defect this guards against: the token-based decoder used here does
// not hide a repeated key.
func requireLinesHaveNoDuplicateKeys(t *testing.T, data []byte) {
	t.Helper()

	lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
	require.NotEmpty(t, lines, "at least one line was logged")
	for _, line := range lines {
		require.NotEmpty(t, line)
		keys := requireNoDuplicateKeys(t, line)
		require.Subset(t, keysOf(keys), reservedLogKeys,
			"every reserved key is a top-level key of line: %s", line)
	}
}

// keysOf returns the keys of a set as a slice, for require.Subset, which
// wants a slice rather than a map.
func keysOf(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}

	return keys
}

// requireNoDuplicateKeys requires line to decode as exactly one JSON value
// with no key repeated in any object it contains, at any depth, and returns
// the keys of its top-level object.
func requireNoDuplicateKeys(t *testing.T, line []byte) map[string]bool {
	t.Helper()

	dec := json.NewDecoder(bytes.NewReader(line))
	keys := consumeJSONValue(t, dec, string(line))
	_, err := dec.Token()
	require.ErrorIs(t, err, io.EOF, "the line is exactly one JSON value: %s", line)

	return keys
}

// consumeJSONValue reads one JSON value from dec with its token-based
// decoder: an object, whose keys it requires to be unique and returns, an
// array, whose elements it checks the same way, or a scalar. line is the
// whole line that is being read, carried along only to name it in a failure.
func consumeJSONValue(t *testing.T, dec *json.Decoder, line string) map[string]bool {
	t.Helper()

	tok, err := dec.Token()
	require.NoError(t, err)

	delim, ok := tok.(json.Delim)
	if !ok {
		// A string, a number, a bool or nil: nothing more to read for it.
		return nil
	}

	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			require.NoError(t, err)
			key, ok := keyTok.(string)
			require.True(t, ok, "object key is a string")
			require.False(t, seen[key], "key %q appears twice in one object of line: %s", key, line)
			seen[key] = true

			consumeJSONValue(t, dec, line)
		}
		_, err = dec.Token() // the closing '}'
		require.NoError(t, err)

		return seen
	case '[':
		for dec.More() {
			consumeJSONValue(t, dec, line)
		}
		_, err = dec.Token() // the closing ']'
		require.NoError(t, err)

		return nil
	default:
		t.Fatalf("unexpected JSON delimiter %v in line: %s", delim, line)

		return nil
	}
}

// startCapturingAuth starts an extension whose logger writes JSON into a
// buffer with the fields a real collector's logger already carries (see
// newCollectorLikeLogger), with the client of kubeClient, and drops the
// start-up line from the buffer: TestCollectorLogLineKeysDoNotCollide's
// "start-up line" subtest already covers it, so every other subtest sees only
// the line its own call leaves behind.
func startCapturingAuth(t *testing.T, cfg *Config, kubeClient kubernetes.Interface) (*k8sAuth, *bytes.Buffer) {
	t.Helper()

	return startCapturingAuthClock(t, cfg, kubeClient, nil)
}

// startCapturingAuthClock is startCapturingAuth with the clock of the cache
// and of the rate limiter in the hand of the test. A clock that is not given
// leaves the real one in place.
func startCapturingAuthClock(
	t *testing.T,
	cfg *Config,
	kubeClient kubernetes.Interface,
	clock *fakeClock,
) (*k8sAuth, *bytes.Buffer) {
	t.Helper()

	buf := &bytes.Buffer{}
	a := newTestExtension(t, cfg, newCollectorLikeLogger(buf))
	a.newClient = func(*Config) (kubernetes.Interface, error) { return kubeClient, nil }
	if clock != nil {
		a.now = clock.Now
	}
	require.NoError(t, a.Start(t.Context(), componenttest.NewNopHost()))
	t.Cleanup(func() { require.NoError(t, a.Shutdown(context.Background())) })
	buf.Reset()

	return a, buf
}

// startCapturingAuthz is startCapturingAuth for an instance with the access
// check: it authenticates every token as authorizedUser and answers every
// access review with reactor.
func startCapturingAuthz(
	t *testing.T,
	attributes ResourceAttributesConfig,
	reactor k8stesting.ReactionFunc,
) (*k8sAuth, *bytes.Buffer) {
	t.Helper()

	return startCapturingAuth(t, authzConfig(accessAttributesConfig(attributes)), authzClient(reactor))
}

// cancelableRequestContext is requestContext with a cancel function, so a
// test can act as a sender that gives up while a review is running.
func cancelableRequestContext(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())

	return client.NewContext(ctx, client.Info{
		Addr: &net.IPAddr{IP: net.IPv4(10, 0, 0, 1)},
	}), cancel
}

// TestCollectorLogLineKeysDoNotCollide pins that no field the extension logs
// collides with a field a real collector's logger already carries. It
// reproduces the defect a real cluster run hit: the collector's own logger
// already carries a field named "resource" (an object with the service's
// instance id, name and version), plus "otelcol.component.id" and
// "otelcol.component.kind" (see newCollectorLikeLogger). The unit tests of
// this package use a logger with none of those fields, so they never saw
// that the start-up line of an instance with the access check named one of
// its own fields "resource" too: the JSON of that line, as a real collector
// writes it, then had the key "resource" twice, and a log pipeline that
// parses it keeps only one.
//
// This test also guards against the fix regressing: newCollectorLikeLogger
// gives every line of this test one occurrence of every key in
// reservedLogKeys already (requireLinesHaveNoDuplicateKeys requires that), so
// a field the extension logs under any of those names always turns into a
// second, colliding occurrence of it.
func TestCollectorLogLineKeysDoNotCollide(t *testing.T) {
	t.Parallel()

	t.Run("start-up line", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name string
			cfg  *Config
		}{
			{name: "authentication only", cfg: baseConfig()},
			{name: "access check with a fixed namespace and name", cfg: authzConfig(fixedDestination())},
			{
				name: "access check with both destinations from headers",
				cfg: authzConfig(accessAttributesConfig(ResourceAttributesConfig{
					NamespaceFromHeader: "x-tenant",
					NameFromHeader:      "x-stream",
				})),
			},
			{name: "configured audiences", cfg: audienceConfig("otel-gateway", "other")},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				buf := &bytes.Buffer{}
				a := newTestExtension(t, tt.cfg, newCollectorLikeLogger(buf))
				a.newClient = func(*Config) (kubernetes.Interface, error) {
					return newFakeClient(tokenReviewReactor(authenticatedStatus())), nil
				}
				require.NoError(t, a.Start(t.Context(), componenttest.NewNopHost()))
				t.Cleanup(func() { require.NoError(t, a.Shutdown(context.Background())) })

				requireLinesHaveNoDuplicateKeys(t, buf.Bytes())
			})
		}
	})

	t.Run("rejection line", func(t *testing.T) {
		t.Parallel()

		// Every case drives the real request that reaches the one place that
		// logs a rejection (reject or rejectLookup), the way TestRejectionLog,
		// forwarding_test.go and TestAuthorize already do, so a field a real
		// call site might one day add is covered as it would really be
		// logged. The two "not readable" reasons are the exceptions:
		// checkedDestination never returns a cause other than the five named
		// ones (missing, repeated, invalid, not forwarded, not in the request
		// metadata), and metadataCheck never returns one other than the last
		// two, so nothing in this package can reach either case except a
		// direct call.
		tests := []struct {
			name string
			// reason is the fixed reason this case's line must name, which
			// pins the case to the rejection it means to drive: errUnavailable
			// alone, for example, is shared by several of these reasons.
			reason string
			run    func(t *testing.T) *bytes.Buffer
		}{
			{
				name:   "no bearer token",
				reason: reasonNoBearerToken,
				run: func(t *testing.T) *bytes.Buffer {
					a, buf := startCapturingAuth(t, baseConfig(), newFakeClient(tokenReviewReactor(authenticatedStatus())))

					_, err := a.Authenticate(requestContext(t), map[string][]string{})
					requireSenderError(t, err, errUnauthenticated)

					return buf
				},
			},
			{
				name:   "token not authenticated",
				reason: reasonNotAuthenticated,
				run: func(t *testing.T) *bytes.Buffer {
					a, buf := startCapturingAuth(t, baseConfig(), newFakeClient(tokenReviewReactor(
						authenticationv1.TokenReviewStatus{Error: "unknown token"})))

					_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
					requireSenderError(t, err, errUnauthenticated)

					return buf
				},
			},
			{
				name:   "audience mismatch",
				reason: reasonWrongAudience,
				run: func(t *testing.T) *bytes.Buffer {
					a, buf := startCapturingAuth(t, audienceConfig("otel-gateway"), newFakeClient(tokenReviewReactor(
						authenticationv1.TokenReviewStatus{
							Authenticated: true,
							User:          authorizedUser,
							Audiences:     []string{"other"},
						})))

					_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
					requireSenderError(t, err, errUnauthenticated)

					return buf
				},
			},
			{
				name:   "token review failed",
				reason: reasonReviewFailed,
				run: func(t *testing.T) *bytes.Buffer {
					a, buf := startCapturingAuth(t, baseConfig(), newFakeClient(failingReactor(errors.New("connection refused"))))

					_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
					requireSenderError(t, err, errUnavailable)

					return buf
				},
			},
			{
				name:   "token review forbidden",
				reason: reasonReviewForbidden,
				run: func(t *testing.T) *bytes.Buffer {
					a, buf := startCapturingAuth(t, baseConfig(),
						newFakeClient(forbiddenReactor(tokenReviewResource, "no RBAC for the collector")))

					_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
					requireSenderError(t, err, errUnavailable)

					return buf
				},
			},
			{
				name:   "access denied",
				reason: reasonAccessDenied,
				run: func(t *testing.T) *bytes.Buffer {
					a, buf := startCapturingAuthz(t, ResourceAttributesConfig{Namespace: "team-a"},
						accessReviewReactor(authorizationv1.SubjectAccessReviewStatus{Denied: true}))

					_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
					requireSenderError(t, err, errDenied)

					return buf
				},
			},
			{
				name:   "access review failed",
				reason: reasonAccessReviewFailed,
				run: func(t *testing.T) *bytes.Buffer {
					a, buf := startCapturingAuthz(t, ResourceAttributesConfig{Namespace: "team-a"},
						failingReactor(errors.New("connection refused")))

					_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
					requireSenderError(t, err, errUnavailable)

					return buf
				},
			},
			{
				name:   "access review forbidden",
				reason: reasonAccessReviewForbidden,
				run: func(t *testing.T) *bytes.Buffer {
					a, buf := startCapturingAuthz(t, ResourceAttributesConfig{Namespace: "team-a"},
						forbiddenReactor(accessReviewResource, "no RBAC for the collector"))

					_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
					requireSenderError(t, err, errUnavailable)

					return buf
				},
			},
			{
				name:   "destination header missing",
				reason: reasonDestinationMissing,
				run: func(t *testing.T) *bytes.Buffer {
					a, buf := startCapturingAuthz(t, ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}, allowAccess())

					_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
					requireSenderError(t, err, errDestinationMissing)

					return buf
				},
			},
			{
				name:   "destination header repeated",
				reason: reasonDestinationRepeated,
				run: func(t *testing.T) *bytes.Buffer {
					a, buf := startCapturingAuthz(t, ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}, allowAccess())

					sources := bearerHeader(testToken)
					sources["x-tenant"] = []string{"team-a", "team-b"}

					_, err := a.Authenticate(requestContext(t), sources)
					requireSenderError(t, err, errDestinationRepeated)

					return buf
				},
			},
			{
				name:   "destination header not valid",
				reason: reasonDestinationInvalid,
				run: func(t *testing.T) *bytes.Buffer {
					a, buf := startCapturingAuthz(t,
						ResourceAttributesConfig{NamespaceFromHeader: "x-tenant", Name: "gateway"}, allowAccess())

					sources := bearerHeader(testToken)
					sources["x-tenant"] = []string{"team-\xff"}

					_, err := a.Authenticate(requestContext(t), sources)
					requireSenderError(t, err, errDestinationInvalid)

					return buf
				},
			},
			{
				name:   "authorization header differs from the request metadata",
				reason: reasonTokenNotForwarded,
				run: func(t *testing.T) *bytes.Buffer {
					a, buf := startCapturingAuth(t, baseConfig(), newFakeClient(tokenReviewReactor(authenticatedStatus())))

					ctx := metadataContext(t, map[string][]string{"authorization": {"Bearer other-token"}})
					_, err := a.Authenticate(ctx, bearerHeader(testToken))
					requireSenderError(t, err, errUnauthenticated)

					return buf
				},
			},
			{
				name:   "destination header differs from the request metadata",
				reason: reasonDestinationNotForwarded,
				run: func(t *testing.T) *bytes.Buffer {
					a, buf := startCapturingAuthz(t, ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}, allowAccess())

					sources := bearerHeader(testToken)
					sources["x-tenant"] = []string{"team-beta"}
					ctx := metadataContext(t, map[string][]string{
						"authorization": {"Bearer " + testToken},
						"x-tenant":      {"team-gamma"},
					})

					_, err := a.Authenticate(ctx, sources)
					requireSenderError(t, err, errDestinationRepeated)

					return buf
				},
			},
			{
				name:   "authorization header is not in the request metadata",
				reason: reasonTokenNotInMetadata,
				run: func(t *testing.T) *bytes.Buffer {
					a, buf := startCapturingAuth(t, baseConfig(), newFakeClient(tokenReviewReactor(authenticatedStatus())))

					ctx := metadataContext(t, map[string][]string{"host": {"gateway"}})
					_, err := a.Authenticate(ctx, bearerHeader(testToken))
					requireSenderError(t, err, errUnauthenticated)

					return buf
				},
			},
			{
				name:   "destination header is not in the request metadata",
				reason: reasonDestinationNotInMetadata,
				run: func(t *testing.T) *bytes.Buffer {
					a, buf := startCapturingAuthz(t, ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}, allowAccess())

					sources := bearerHeader(testToken)
					sources["x-tenant"] = []string{"team-beta"}
					ctx := metadataContext(t, map[string][]string{
						"authorization": {"Bearer " + testToken},
					})

					_, err := a.Authenticate(ctx, sources)
					requireSenderError(t, err, errDestinationRepeated)

					return buf
				},
			},
			{
				// checkedDestination only ever returns a *destinationError
				// wrapping one of five causes (missing, repeated, invalid,
				// not forwarded, not in the request metadata), each of which
				// authorize's switch names, so its default case, which logs
				// this reason, cannot be reached from a request: it exists for
				// a cause checkedDestination does not have today. This case
				// drives it directly, as the only way to produce its line at
				// all.
				name:   "destination not readable",
				reason: reasonDestinationUnreadable,
				run: func(t *testing.T) *bytes.Buffer {
					buf := &bytes.Buffer{}
					a := newTestExtension(t, baseConfig(), newCollectorLikeLogger(buf))

					_ = a.reject(requestContext(t), outcomeError, errUnavailable, reasonDestinationUnreadable,
						authorizedUser.Username, errors.New("the header value is not valid"),
						destinationFields(accessAttributes{namespace: "team-a"}, testToken)...)

					return buf
				},
			},
			{
				// The same for the token: metadataCheck returns one of two
				// causes, both of which Authenticate's switch names, so its
				// default case cannot be reached from a request either.
				name:   "authorization header not readable",
				reason: reasonTokenUnreadable,
				run: func(t *testing.T) *bytes.Buffer {
					buf := &bytes.Buffer{}
					a := newTestExtension(t, baseConfig(), newCollectorLikeLogger(buf))

					_ = a.reject(requestContext(t), outcomeError, errUnavailable, reasonTokenUnreadable,
						"", errors.New("the header cannot be read"))

					return buf
				},
			},
			{
				name:   "review rate limit reached",
				reason: reasonRateLimited,
				run: func(t *testing.T) *bytes.Buffer {
					clock := newFakeClock()
					a, buf := startCapturingAuthClock(t, withOneReview(authzConfig(fixedDestination())),
						authzClient(allowAccess()), clock)

					_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
					requireSenderError(t, err, errLimited, "the token review used the only review there was")

					return buf
				},
			},
			{
				name:   "authenticator not running",
				reason: reasonNotRunning,
				run: func(t *testing.T) *bytes.Buffer {
					buf := &bytes.Buffer{}
					a := newTestExtension(t, baseConfig(), newCollectorLikeLogger(buf))

					_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
					requireSenderError(t, err, errUnavailable)

					return buf
				},
			},
			{
				// lookup's own context ends while the review it asked for is
				// still running, held by the gate: no reviewer answers before
				// the sender gives up.
				name:   "request cancelled",
				reason: reasonRequestCancelled,
				run: func(t *testing.T) *bytes.Buffer {
					var buf *bytes.Buffer
					synctest.Test(t, func(t *testing.T) {
						gate := newReviewGate()
						kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
						var a *k8sAuth
						a, buf = startCapturingAuth(t, baseConfig(), gateReviews(kubeClient, gate, nil))

						ctx, cancel := cancelableRequestContext(t)
						errCh := make(chan error, 1)
						go func() {
							_, err := a.Authenticate(ctx, bearerHeader(testToken))
							errCh <- err
						}()

						synctest.Wait()
						require.Len(t, gate.started(), 1, "the review is running when the request is cancelled")
						cancel()
						requireSenderError(t, <-errCh, errUnavailable)

						// Let the review the gate still holds finish, so no
						// goroutine of this subtest outlives it.
						gate.open()
						synctest.Wait()
					})

					return buf
				},
			},
			{
				// st.ctx, the context every review runs with, ends when
				// Shutdown is called while a review is still running: no
				// reviewer answers before the extension itself is gone.
				name:   "authenticator shutting down",
				reason: reasonShuttingDown,
				run: func(t *testing.T) *bytes.Buffer {
					var buf *bytes.Buffer
					synctest.Test(t, func(t *testing.T) {
						gate := newReviewGate()
						kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
						var a *k8sAuth
						a, buf = startCapturingAuth(t, baseConfig(), gateReviews(kubeClient, gate, nil))

						errCh := make(chan error, 1)
						go func() {
							_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
							errCh <- err
						}()

						synctest.Wait()
						require.Len(t, gate.started(), 1, "the review is running when the extension shuts down")
						require.NoError(t, a.Shutdown(context.Background()))
						requireSenderError(t, <-errCh, errUnavailable)

						gate.open()
						synctest.Wait()
					})

					return buf
				},
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				data := tt.run(t).Bytes()
				lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
				require.Len(t, lines, 1, "exactly one line is logged per rejected request")

				var decoded map[string]any
				require.NoError(t, json.Unmarshal(lines[0], &decoded))
				require.Equal(t, tt.reason, decoded["reason"],
					"the line names the reason this case means to drive, not some other one that shares its sender error")

				requireLinesHaveNoDuplicateKeys(t, data)
			})
		}
	})

	t.Run("panicked line", func(t *testing.T) {
		t.Parallel()

		a, buf := startCapturingAuth(t, baseConfig(), newFakeClient(panicReactor("a bug in the review")))

		_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		requireSenderError(t, err, errUnavailable)

		data := buf.Bytes()
		lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
		require.Len(t, lines, 2, "the stack of the panic and the rejection of the request")

		var rejected map[string]any
		require.NoError(t, json.Unmarshal(lines[1], &rejected))
		require.Equal(t, reasonReviewFailed, rejected["reason"])

		requireLinesHaveNoDuplicateKeys(t, data)
	})
}
