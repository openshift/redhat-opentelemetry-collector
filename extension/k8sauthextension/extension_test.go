// SPDX-License-Identifier: Apache-2.0

package k8sauthextension

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/client"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/extension"
	"go.opentelemetry.io/collector/extension/extensiontest"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/grpc/status"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/openshift/redhat-opentelemetry-collector/extension/k8sauthextension/internal/metadata"
)

const testToken = "secret-token"

// newTestExtension returns an unstarted extension with the logger of the test
// and internal telemetry that goes nowhere. The tests of the metrics use
// newMeteredExtension instead.
func newTestExtension(t *testing.T, cfg *Config, logger *zap.Logger) *k8sAuth {
	t.Helper()

	return buildTestExtension(t, cfg, logger, extensiontest.NewNopSettings(metadata.Type))
}

func buildTestExtension(t *testing.T, cfg *Config, logger *zap.Logger, set extension.Settings) *k8sAuth {
	t.Helper()

	set.Logger = logger
	a, err := newExtension(cfg, set)
	require.NoError(t, err)

	return a
}

// newTestAuth returns a started extension that reviews tokens with client. The
// observer takes every level, so that a test can also assert that nothing at
// all was logged about its requests.
func newTestAuth(t *testing.T, cfg *Config, kubeClient kubernetes.Interface) (*k8sAuth, *observer.ObservedLogs) {
	t.Helper()

	return newTestAuthClock(t, cfg, kubeClient, nil)
}

// newTestAuthClock is newTestAuth with the clock of the cache and of the rate
// limiter in the hand of the test. A clock that is not given leaves the real
// one in place.
func newTestAuthClock(
	t *testing.T,
	cfg *Config,
	kubeClient kubernetes.Interface,
	clock *fakeClock,
) (*k8sAuth, *observer.ObservedLogs) {
	t.Helper()

	core, logs := observer.New(zap.DebugLevel)
	a := newTestExtension(t, cfg, zap.New(core))
	startTestAuth(t, a, kubeClient, clock, logs)

	return a, logs
}

// startTestAuth starts a with the client and the clock of the test and takes
// the start-up line out of the observed logs, so that a test sees only the
// lines about its own requests. TestStartupLog asserts that line.
func startTestAuth(
	t *testing.T,
	a *k8sAuth,
	kubeClient kubernetes.Interface,
	clock *fakeClock,
	logs *observer.ObservedLogs,
) {
	t.Helper()

	a.newClient = func(*Config) (kubernetes.Interface, error) { return kubeClient, nil }
	if clock != nil {
		a.now = clock.Now
	}
	require.NoError(t, a.Start(t.Context(), componenttest.NewNopHost()))
	t.Cleanup(func() {
		require.NoError(t, a.Shutdown(context.Background()))
	})

	started := logs.TakeAll()
	require.Len(t, started, 1, "a started extension logs one line")
	require.Equal(t, startedMessage, started[0].Message)
}

// requireSenderError checks that a request was rejected with exactly one of the
// fixed sender errors.
//
// It asserts twice on purpose: ErrorIs says what is wrong when the request was
// not rejected at all, and Same then pins the error to that one value, so that
// neither another sentinel of the same text nor the sentinel with something
// added to it passes.
func requireSenderError(t *testing.T, err, want error, msgAndArgs ...any) {
	t.Helper()

	require.ErrorIs(t, err, want, msgAndArgs...)
	require.Same(t, want, err, msgAndArgs...)
}

// requestContext returns a context that carries the client details of an
// incoming request, as the receivers set them.
//
// Its client details carry no metadata, which is what a receiver that does not
// set include_metadata leaves behind: nothing of such a request is forwarded,
// so the extension checks its headers alone. A test that is about a receiver
// with include_metadata builds its client details with metadataContext.
func requestContext(t *testing.T) context.Context {
	t.Helper()

	return client.NewContext(t.Context(), client.Info{
		Addr: &net.IPAddr{IP: net.IPv4(10, 0, 0, 1)},
	})
}

func bearerHeader(token string) map[string][]string {
	return map[string][]string{"authorization": {"Bearer " + token}}
}

func TestAuthenticate(t *testing.T) {
	t.Parallel()

	authenticated := authenticationv1.TokenReviewStatus{
		Authenticated: true,
		User: authenticationv1.UserInfo{
			Username: "system:serviceaccount:team-a:agent",
			Groups:   []string{"system:serviceaccounts"},
		},
	}

	t.Run("accepts a valid token", func(t *testing.T) {
		t.Parallel()

		kubeClient := newFakeClient(tokenReviewReactor(authenticated))
		a, logs := newTestAuth(t, baseConfig(), kubeClient)

		// The client details of a receiver with include_metadata: the token the
		// extension reviews is the one they carry, which is the one a pipeline
		// forwards.
		ctx, err := a.Authenticate(metadataContext(t, map[string][]string{
			"user-agent":    {"otelcol/1.0"},
			"authorization": {"Bearer " + testToken},
		}), bearerHeader(testToken))
		require.NoError(t, err)
		require.Empty(t, logs.All(), "an accepted request is not logged")

		info := client.FromContext(ctx)
		require.NotNil(t, info.Auth)
		require.Equal(t, "system:serviceaccount:team-a:agent", info.Auth.GetAttribute("subject"))
		require.Equal(t, []string{"system:serviceaccounts"}, info.Auth.GetAttribute("membership"))

		require.Equal(t, &net.IPAddr{IP: net.IPv4(10, 0, 0, 1)}, info.Addr, "the client address is kept")
		require.Equal(t, []string{"otelcol/1.0"}, info.Metadata.Get("user-agent"), "the request metadata is kept")

		require.Equal(t, []authenticationv1.TokenReviewSpec{{Token: testToken}}, tokenReviewSpecs(t, kubeClient))
	})

	t.Run("sends the configured audiences", func(t *testing.T) {
		t.Parallel()

		status := authenticated
		status.Audiences = []string{"otel-gateway"}
		kubeClient := newFakeClient(tokenReviewReactor(status))
		a, _ := newTestAuth(t, audienceConfig("otel-gateway"), kubeClient)

		_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		require.NoError(t, err)
		require.Equal(t, []authenticationv1.TokenReviewSpec{{
			Token:     testToken,
			Audiences: []string{"otel-gateway"},
		}}, tokenReviewSpecs(t, kubeClient))
	})

	t.Run("rejects a token of another audience", func(t *testing.T) {
		t.Parallel()

		status := authenticated
		status.Audiences = []string{"other"}
		a, logs := newTestAuth(t, audienceConfig("otel-gateway"), newFakeClient(tokenReviewReactor(status)))

		ctx, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		requireSenderError(t, err, errUnauthenticated, "the sender sees the fixed text and nothing else")
		require.Nil(t, client.FromContext(ctx).Auth)

		entries := logs.All()
		require.Len(t, entries, 1)
		require.Equal(t, zap.WarnLevel, entries[0].Level)
		require.Equal(t, "Request rejected: unauthenticated", entries[0].Message)
		fields := entries[0].ContextMap()
		require.Equal(t, "unauthenticated", fields["outcome"])
		require.Equal(t, "token audience mismatch", fields["reason"])
		require.Equal(t, "system:serviceaccount:team-a:agent", fields["user"],
			"the API server knew the user, so the log names it")
	})

	t.Run("rejections", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name string
			// reactor answers the token review with a text that carries the
			// token, unless apiDetail is false.
			reactor   k8stesting.ReactionFunc
			apiDetail bool
			expected  error
			outcome   string
			reason    string
		}{
			{
				name: "token not authenticated",
				reactor: tokenReviewReactor(authenticationv1.TokenReviewStatus{
					Authenticated: false,
					Error:         "unknown token " + testToken,
				}),
				apiDetail: true,
				expected:  errUnauthenticated,
				outcome:   "unauthenticated",
				reason:    "token not authenticated",
			},
			{
				name:      "the API call fails",
				reactor:   failingReactor(errors.New("connection refused for " + testToken)),
				apiDetail: true,
				expected:  errUnavailable,
				outcome:   "error",
				reason:    "token review failed",
			},
			{
				name: "authenticated with an error set",
				reactor: tokenReviewReactor(authenticationv1.TokenReviewStatus{
					Authenticated: true,
					User:          authenticationv1.UserInfo{Username: "alice"},
					Error:         "the token " + testToken + " could not be checked",
				}),
				apiDetail: true,
				expected:  errUnavailable,
				outcome:   "error",
				reason:    "token review failed",
			},
			{
				name:     "authenticated without a user name",
				reactor:  tokenReviewReactor(authenticationv1.TokenReviewStatus{Authenticated: true}),
				expected: errUnavailable,
				outcome:  "error",
				reason:   "token review failed",
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				a, logs := newTestAuth(t, baseConfig(), newFakeClient(tt.reactor))

				ctx, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, tt.expected, "the sender sees the fixed text and nothing else")
				require.Nil(t, client.FromContext(ctx).Auth, "a rejected request carries no identity")

				entries := logs.All()
				require.Len(t, entries, 1, "one line is logged per rejection")
				entry := entries[0]
				require.Equal(t, rejectedMessagePrefix+tt.outcome, entry.Message,
					"the outcome is part of the message, so a log sampler cannot hide a rare one")
				require.Equal(t, zap.WarnLevel, entry.Level)
				fields := entry.ContextMap()
				require.Equal(t, tt.outcome, fields["outcome"])
				require.Equal(t, tt.reason, fields["reason"])
				require.NotContains(t, fields, "user", "no user is known for these rejections")
				for _, value := range fields {
					text, ok := value.(string)
					require.True(t, ok, "unexpected field value %v", value)
					require.NotContains(t, text, testToken, "the token never reaches the log")
				}
				if tt.apiDetail {
					require.Contains(t, fields["error"], "[REDACTED]", "the API detail is logged, redacted")
				}
			})
		}
	})

	t.Run("rejects a request without a usable token and makes no API call", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name    string
			sources map[string][]string
		}{
			{name: "no sources"},
			{name: "no header", sources: map[string][]string{}},
			{name: "empty value", sources: map[string][]string{"authorization": {""}}},
			{name: "other scheme", sources: map[string][]string{"authorization": {"Basic x"}}},
			{
				name: "two case variants of the key",
				sources: map[string][]string{
					"Authorization": {"Bearer a"},
					"authorization": {"Bearer b"},
				},
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				kubeClient := newFakeClient(tokenReviewReactor(authenticated))
				a, logs := newTestAuth(t, baseConfig(), kubeClient)

				ctx, err := a.Authenticate(requestContext(t), tt.sources)
				requireSenderError(t, err, errUnauthenticated)
				require.Nil(t, client.FromContext(ctx).Auth)
				require.Empty(t, kubeClient.Actions(), "no token means no API call")

				entries := logs.All()
				require.Len(t, entries, 1)
				fields := entries[0].ContextMap()
				require.Equal(t, "unauthenticated", fields["outcome"])
				require.Equal(t, "no bearer token", fields["reason"])
			})
		}
	})

	// A bearer token is a credential of a few hundred bytes. A value far over
	// that is no token: it is not hashed into a cache key and costs no API
	// call, so a sender cannot make the extension work on what it sends.
	t.Run("a token over the bound is no usable token", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name     string
			length   int
			reviewed bool
		}{
			{name: "as long as the bound allows", length: 65536, reviewed: true},
			{name: "one byte over the bound", length: 65537},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				kubeClient := newFakeClient(tokenReviewReactor(authenticated))
				a, logs := newTestAuth(t, baseConfig(), kubeClient)

				token := strings.Repeat("t", tt.length)
				ctx, err := a.Authenticate(requestContext(t), bearerHeader(token))
				if tt.reviewed {
					require.NoError(t, err)
					require.Equal(t, []authenticationv1.TokenReviewSpec{{Token: token}},
						tokenReviewSpecs(t, kubeClient))
					require.Empty(t, logs.All())

					return
				}

				requireSenderError(t, err, errUnauthenticated)
				require.Nil(t, client.FromContext(ctx).Auth)
				require.Empty(t, kubeClient.Actions(), "a token over the bound costs no API call")

				entries := logs.All()
				require.Len(t, entries, 1)
				fields := entries[0].ContextMap()
				require.Equal(t, "unauthenticated", fields["outcome"])
				require.Equal(t, reasonNoBearerToken, fields["reason"])
				for key, value := range fields {
					text, ok := value.(string)
					require.True(t, ok, "unexpected field value %v", value)
					require.NotContains(t, text, token, "field %q carries the token", key)
				}
			})
		}
	})

	t.Run("rejects a request before the extension is started", func(t *testing.T) {
		t.Parallel()

		core, logs := observer.New(zap.DebugLevel)
		a := newTestExtension(t, baseConfig(), zap.New(core))

		ctx, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		requireSenderError(t, err, errUnavailable)
		require.Nil(t, client.FromContext(ctx).Auth)
		require.Len(t, logs.All(), 1)
		fields := logs.All()[0].ContextMap()
		require.Equal(t, "error", fields["outcome"])
		require.Equal(t, "authenticator not running", fields["reason"])
	})
}

// authorizedUser is the identity the token review returns in TestAuthorize.
var authorizedUser = authenticationv1.UserInfo{
	Username: "system:serviceaccount:team-a:agent",
	UID:      "11111111-2222-3333-4444-555555555555",
	Groups:   []string{"system:serviceaccounts"},
	Extra: map[string]authenticationv1.ExtraValue{
		"authentication.kubernetes.io/pod-name": {"agent-0"},
	},
}

// accessAttributesConfig returns resource attributes that name the fixed group,
// resource and verb of the tests, with the destination of the caller.
func accessAttributesConfig(destination ResourceAttributesConfig) ResourceAttributesConfig {
	destination.Group = "telemetry.opentelemetry.io"
	destination.Resource = "traces"
	destination.Verb = "create"

	return destination
}

// authzClient returns a client that authenticates every token as
// authorizedUser and answers every access review with reactor.
func authzClient(reactor k8stesting.ReactionFunc) *fake.Clientset {
	return withAccessReviews(newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
		Authenticated: true,
		User:          authorizedUser,
	})), reactor)
}

// newTestAuthz returns a started extension that authorizes with attributes,
// authenticates every token as authorizedUser and answers every access review
// with reactor.
func newTestAuthz(
	t *testing.T,
	attributes ResourceAttributesConfig,
	reactor k8stesting.ReactionFunc,
) (*k8sAuth, *observer.ObservedLogs, *fake.Clientset) {
	t.Helper()

	kubeClient := authzClient(reactor)
	a, logs := newTestAuth(t, authzConfig(accessAttributesConfig(attributes)), kubeClient)

	return a, logs, kubeClient
}

// allowAccess answers every access review with an allowed decision.
func allowAccess() k8stesting.ReactionFunc {
	return accessReviewReactor(authorizationv1.SubjectAccessReviewStatus{Allowed: true})
}

func TestAuthorize(t *testing.T) {
	t.Parallel()

	t.Run("without an authorization block no access review is sent", func(t *testing.T) {
		t.Parallel()

		kubeClient := withAccessReviews(newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
			Authenticated: true,
			User:          authorizedUser,
		})), allowAccess())
		a, logs := newTestAuth(t, baseConfig(), kubeClient)

		ctx, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		require.NoError(t, err)
		require.Empty(t, logs.All())
		require.Empty(t, accessReviewSpecs(t, kubeClient), "no block means no access review")

		info := client.FromContext(ctx)
		require.NotContains(t, info.Auth.GetAttributeNames(), "authorized.namespace")
		require.NotContains(t, info.Auth.GetAttributeNames(), "authorized.name")
	})

	t.Run("a fixed destination is allowed", func(t *testing.T) {
		t.Parallel()

		a, logs, kubeClient := newTestAuthz(t, ResourceAttributesConfig{
			Namespace: "team-a",
			Name:      "gateway",
		}, allowAccess())

		ctx, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		require.NoError(t, err)
		require.Empty(t, logs.All(), "an accepted request is not logged")

		require.Equal(t, []authorizationv1.SubjectAccessReviewSpec{{
			User:   "system:serviceaccount:team-a:agent",
			UID:    "11111111-2222-3333-4444-555555555555",
			Groups: []string{"system:serviceaccounts"},
			Extra: map[string]authorizationv1.ExtraValue{
				"authentication.kubernetes.io/pod-name": {"agent-0"},
			},
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Group:     "telemetry.opentelemetry.io",
				Resource:  "traces",
				Verb:      "create",
				Namespace: "team-a",
				Name:      "gateway",
			},
		}}, accessReviewSpecs(t, kubeClient))

		info := client.FromContext(ctx)
		require.Equal(t, "system:serviceaccount:team-a:agent", info.Auth.GetAttribute("subject"))
		require.Nil(t, info.Auth.GetAttribute("authorized.namespace"),
			"a fixed destination is no attribute: the sender did not name it")
		require.Nil(t, info.Auth.GetAttribute("authorized.name"))
	})

	t.Run("the namespace comes from a header", func(t *testing.T) {
		t.Parallel()

		a, _, kubeClient := newTestAuthz(t, ResourceAttributesConfig{
			NamespaceFromHeader: "x-tenant",
		}, allowAccess())

		sources := bearerHeader(testToken)
		sources["X-Tenant"] = []string{"team-b"}

		ctx, err := a.Authenticate(requestContext(t), sources)
		require.NoError(t, err)

		specs := accessReviewSpecs(t, kubeClient)
		require.Len(t, specs, 1)
		require.Equal(t, "team-b", specs[0].ResourceAttributes.Namespace)
		require.Empty(t, specs[0].ResourceAttributes.Name)

		info := client.FromContext(ctx)
		require.Equal(t, "team-b", info.Auth.GetAttribute("authorized.namespace"))
		require.Nil(t, info.Auth.GetAttribute("authorized.name"))
		require.Contains(t, info.Auth.GetAttributeNames(), "authorized.namespace")
		require.NotContains(t, info.Auth.GetAttributeNames(), "authorized.name")
	})

	t.Run("the name comes from a header", func(t *testing.T) {
		t.Parallel()

		a, _, kubeClient := newTestAuthz(t, ResourceAttributesConfig{
			Namespace:      "team-a",
			NameFromHeader: "x-stream",
		}, allowAccess())

		sources := bearerHeader(testToken)
		sources["x-stream"] = []string{"errors"}

		ctx, err := a.Authenticate(requestContext(t), sources)
		require.NoError(t, err)

		specs := accessReviewSpecs(t, kubeClient)
		require.Len(t, specs, 1)
		require.Equal(t, "team-a", specs[0].ResourceAttributes.Namespace)
		require.Equal(t, "errors", specs[0].ResourceAttributes.Name)

		info := client.FromContext(ctx)
		require.Equal(t, "errors", info.Auth.GetAttribute("authorized.name"))
		require.Nil(t, info.Auth.GetAttribute("authorized.namespace"),
			"the namespace is fixed, so the sender did not name it")
	})

	t.Run("both destinations come from a header", func(t *testing.T) {
		t.Parallel()

		a, _, kubeClient := newTestAuthz(t, ResourceAttributesConfig{
			NamespaceFromHeader: "x-tenant",
			NameFromHeader:      "x-stream",
		}, allowAccess())

		sources := bearerHeader(testToken)
		sources["x-tenant"] = []string{"team-b"}
		sources["x-stream"] = []string{"errors"}

		ctx, err := a.Authenticate(requestContext(t), sources)
		require.NoError(t, err)

		specs := accessReviewSpecs(t, kubeClient)
		require.Len(t, specs, 1)
		require.Equal(t, "team-b", specs[0].ResourceAttributes.Namespace)
		require.Equal(t, "errors", specs[0].ResourceAttributes.Name)

		info := client.FromContext(ctx)
		require.Equal(t, "team-b", info.Auth.GetAttribute("authorized.namespace"))
		require.Equal(t, "errors", info.Auth.GetAttribute("authorized.name"))
	})

	t.Run("denied", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name      string
			status    authorizationv1.SubjectAccessReviewStatus
			apiDetail string
		}{
			{
				name: "denied with a reason",
				status: authorizationv1.SubjectAccessReviewStatus{
					Denied: true,
					Reason: "no RoleBinding for this user",
				},
				apiDetail: "no RoleBinding for this user",
			},
			{
				name:   "no opinion",
				status: authorizationv1.SubjectAccessReviewStatus{},
			},
			{
				name: "denied with an evaluation error",
				status: authorizationv1.SubjectAccessReviewStatus{
					EvaluationError: "the webhook authorizer timed out",
				},
				apiDetail: "the webhook authorizer timed out",
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				a, logs, _ := newTestAuthz(t, ResourceAttributesConfig{
					Namespace: "team-a",
					Name:      "gateway",
				}, accessReviewReactor(tt.status))

				ctx, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, errDenied, "the sender sees the fixed text and nothing else")
				require.Nil(t, client.FromContext(ctx).Auth, "a rejected request carries no identity")

				entries := logs.All()
				require.Len(t, entries, 1)
				require.Equal(t, zap.WarnLevel, entries[0].Level)
				fields := entries[0].ContextMap()
				require.Equal(t, "denied", fields["outcome"])
				require.Equal(t, "access denied", fields["reason"])
				require.Equal(t, "system:serviceaccount:team-a:agent", fields["user"])
				require.Equal(t, "team-a", fields["namespace"], "the log names the destination")
				require.Equal(t, "gateway", fields["name"])
				if tt.apiDetail == "" {
					require.NotContains(t, fields, "error")
					return
				}
				require.Equal(t, tt.apiDetail, fields["error"], "what the API server said is logged")
			})
		}
	})

	t.Run("the access review call fails", func(t *testing.T) {
		t.Parallel()

		a, logs, _ := newTestAuthz(t, ResourceAttributesConfig{
			NamespaceFromHeader: "x-tenant",
		}, failingReactor(errors.New("connection refused")))

		sources := bearerHeader(testToken)
		sources["x-tenant"] = []string{"team-b"}

		ctx, err := a.Authenticate(requestContext(t), sources)
		requireSenderError(t, err, errUnavailable, "a failed call fails closed")
		require.Nil(t, client.FromContext(ctx).Auth)

		entries := logs.All()
		require.Len(t, entries, 1)
		fields := entries[0].ContextMap()
		require.Equal(t, "error", fields["outcome"])
		require.Equal(t, "access review failed", fields["reason"])
		require.Equal(t, "system:serviceaccount:team-a:agent", fields["user"])
		require.Equal(t, "team-b", fields["namespace"])
		require.Contains(t, fields["error"], "connection refused")
	})

	t.Run("a destination header that is missing or repeated", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name       string
			attributes ResourceAttributesConfig
			sources    map[string][]string
			expected   error
			reason     string
			// fields are the log fields the rejection must carry besides the
			// outcome, the reason and the user.
			fields map[string]string
		}{
			{
				name:       "namespace header missing",
				attributes: ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"},
				expected:   errDestinationMissing,
				reason:     "destination header missing",
				fields:     map[string]string{"header": "x-tenant"},
			},
			{
				name: "namespace header missing with a fixed name",
				attributes: ResourceAttributesConfig{
					NamespaceFromHeader: "x-tenant",
					Name:                "gateway",
				},
				expected: errDestinationMissing,
				reason:   "destination header missing",
				fields: map[string]string{
					"header": "x-tenant",
					"name":   "gateway",
				},
			},
			{
				name: "name header repeated with a good namespace header",
				attributes: ResourceAttributesConfig{
					NamespaceFromHeader: "x-tenant",
					NameFromHeader:      "x-stream",
				},
				sources: map[string][]string{
					"x-tenant": {"team-b"},
					"x-stream": {"errors", "traces"},
				},
				expected: errDestinationRepeated,
				reason:   "destination header repeated",
				fields: map[string]string{
					"header":    "x-stream",
					"namespace": "team-b",
				},
			},
			{
				name:       "namespace header empty",
				attributes: ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"},
				sources:    map[string][]string{"x-tenant": {""}},
				expected:   errDestinationMissing,
				reason:     "destination header missing",
			},
			{
				name:       "namespace header repeated",
				attributes: ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"},
				sources:    map[string][]string{"x-tenant": {"team-a", "team-b"}},
				expected:   errDestinationRepeated,
				reason:     "destination header repeated",
			},
			{
				name:       "namespace header joined with a comma",
				attributes: ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"},
				sources:    map[string][]string{"x-tenant": {"team-a,team-b"}},
				expected:   errDestinationRepeated,
				reason:     "destination header repeated",
			},
			{
				name: "name header missing while the namespace header is there",
				attributes: ResourceAttributesConfig{
					NamespaceFromHeader: "x-tenant",
					NameFromHeader:      "x-stream",
				},
				sources:  map[string][]string{"x-tenant": {"team-a"}},
				expected: errDestinationMissing,
				reason:   "destination header missing",
				fields: map[string]string{
					"header":    "x-stream",
					"namespace": "team-a",
				},
			},
			{
				name: "both headers wrong: the namespace is reported",
				attributes: ResourceAttributesConfig{
					NamespaceFromHeader: "x-tenant",
					NameFromHeader:      "x-stream",
				},
				sources:  map[string][]string{"x-stream": {"a", "b"}},
				expected: errDestinationMissing,
				reason:   "destination header missing",
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				a, logs, kubeClient := newTestAuthz(t, tt.attributes, allowAccess())

				sources := bearerHeader(testToken)
				for key, values := range tt.sources {
					sources[key] = values
				}

				ctx, err := a.Authenticate(requestContext(t), sources)
				requireSenderError(t, err, tt.expected)
				require.Nil(t, client.FromContext(ctx).Auth)
				require.Empty(t, accessReviewSpecs(t, kubeClient),
					"a destination that cannot be read means no access review")

				entries := logs.All()
				require.Len(t, entries, 1)
				fields := entries[0].ContextMap()
				require.Equal(t, "denied", fields["outcome"])
				require.Equal(t, tt.reason, fields["reason"])
				require.Equal(t, "system:serviceaccount:team-a:agent", fields["user"])
				for key, value := range tt.fields {
					require.Equal(t, value, fields[key], "log field %q", key)
				}
				for _, key := range []string{"namespace", "name"} {
					if _, expected := tt.fields[key]; !expected {
						require.NotContains(t, fields, key,
							"only a destination value that is known is logged")
					}
				}
			})
		}
	})

	// What the log line of a rejection carries about the destination the sender
	// named. A value longer than this is refused before any review, so cutting
	// is pinned by TestLoggedValue and not here.
	t.Run("the destination value of the log line", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name     string
			value    string
			expected string
		}{
			{
				name:     "as long as a Kubernetes name",
				value:    strings.Repeat("a", 253),
				expected: strings.Repeat("a", 253),
			},
			{
				name:     "the token in a long value is removed first",
				value:    strings.Repeat("a", 240) + testToken,
				expected: strings.Repeat("a", 240) + "[REDACTED]",
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				a, logs, kubeClient := newTestAuthz(t, ResourceAttributesConfig{
					NamespaceFromHeader: "x-tenant",
				}, accessReviewReactor(authorizationv1.SubjectAccessReviewStatus{Denied: true}))

				sources := bearerHeader(testToken)
				sources["x-tenant"] = []string{tt.value}

				_, err := a.Authenticate(requestContext(t), sources)
				requireSenderError(t, err, errDenied)

				entries := logs.All()
				require.Len(t, entries, 1)
				require.Equal(t, tt.expected, entries[0].ContextMap()["namespace"])

				specs := accessReviewSpecs(t, kubeClient)
				require.Len(t, specs, 1)
				require.Equal(t, tt.value, specs[0].ResourceAttributes.Namespace,
					"the access review asks about the complete value")
			})
		}
	})

	// A destination value is sent to the API server as JSON, exposed to the
	// pipeline as it arrived and cut into a log line, so a value those three
	// cannot all carry the same way is refused before a review is spent on it.
	t.Run("a destination value that cannot be used is refused", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name  string
			value string
		}{
			{name: "not valid UTF-8", value: "team-\xff"},
			{name: "a control character", value: "team\na"},
			{name: "one byte longer than a Kubernetes name", value: strings.Repeat("a", 254)},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				a, logs, kubeClient := newTestAuthz(t, ResourceAttributesConfig{
					NamespaceFromHeader: "x-tenant",
					Name:                "gateway",
				}, allowAccess())

				sources := bearerHeader(testToken)
				sources["x-tenant"] = []string{tt.value}

				ctx, err := a.Authenticate(requestContext(t), sources)
				requireSenderError(t, err, errDestinationInvalid)
				require.Nil(t, client.FromContext(ctx).Auth)
				require.Empty(t, accessReviewSpecs(t, kubeClient),
					"a value that cannot be used costs no access review")

				entries := logs.All()
				require.Len(t, entries, 1)
				fields := entries[0].ContextMap()
				require.Equal(t, "denied", fields["outcome"])
				require.Equal(t, reasonDestinationInvalid, fields["reason"])
				require.Equal(t, "x-tenant", fields["header"])
				require.Equal(t, "system:serviceaccount:team-a:agent", fields["user"])
				require.Equal(t, "gateway", fields["name"], "the fixed part of the destination is logged")
				require.NotContains(t, fields, "namespace", "the value that was refused is not")
			})
		}
	})

	t.Run("a bad token is reported before the destination header", func(t *testing.T) {
		t.Parallel()

		kubeClient := withAccessReviews(newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
			Authenticated: false,
		})), allowAccess())
		a, logs := newTestAuth(t, authzConfig(accessAttributesConfig(ResourceAttributesConfig{
			NamespaceFromHeader: "x-tenant",
		})), kubeClient)

		ctx, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		requireSenderError(t, err, errUnauthenticated,
			"an unauthenticated sender does not learn about the header rule")
		require.Nil(t, client.FromContext(ctx).Auth)
		require.Empty(t, accessReviewSpecs(t, kubeClient))

		fields := logs.All()[0].ContextMap()
		require.Equal(t, "unauthenticated", fields["outcome"])
		require.Equal(t, "token not authenticated", fields["reason"])
	})

	// A sender can put its own token in a destination header, and the API server
	// can echo that value back, so every text of such a rejection is redacted.
	t.Run("a token in a destination header never reaches the log", func(t *testing.T) {
		t.Parallel()

		denyWithToken := accessReviewReactor(authorizationv1.SubjectAccessReviewStatus{
			Denied: true,
			Reason: "no access to " + testToken,
		})

		tests := []struct {
			name       string
			attributes ResourceAttributesConfig
			header     string
			reactor    k8stesting.ReactionFunc
			expected   error
			field      string
		}{
			{
				name:       "the denial reason echoes the token",
				attributes: ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"},
				header:     "x-tenant",
				reactor:    denyWithToken,
				expected:   errDenied,
				field:      "namespace",
			},
			{
				name:       "the name header carries the token",
				attributes: ResourceAttributesConfig{NameFromHeader: "x-stream"},
				header:     "x-stream",
				reactor:    denyWithToken,
				expected:   errDenied,
				field:      "name",
			},
			{
				name:       "the API error echoes the token",
				attributes: ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"},
				header:     "x-tenant",
				reactor:    failingReactor(errors.New("post of " + testToken + " failed")),
				expected:   errUnavailable,
				field:      "namespace",
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				a, logs, _ := newTestAuthz(t, tt.attributes, tt.reactor)

				sources := bearerHeader(testToken)
				sources[tt.header] = []string{testToken}

				_, err := a.Authenticate(requestContext(t), sources)
				requireSenderError(t, err, tt.expected)
				require.NotContains(t, err.Error(), testToken)

				entries := logs.All()
				require.Len(t, entries, 1)
				fields := entries[0].ContextMap()
				for key, value := range fields {
					text, ok := value.(string)
					require.True(t, ok, "unexpected field value %v", value)
					require.NotContains(t, text, testToken, "field %q carries the token", key)
				}
				require.Equal(t, "[REDACTED]", fields[tt.field], "the destination is logged, redacted")
				require.Contains(t, fields["error"], "[REDACTED]", "the API text is logged, redacted")
			})
		}
	})
}

func TestStartShutdown(t *testing.T) {
	t.Parallel()

	t.Run("start builds the client", func(t *testing.T) {
		t.Parallel()

		var got *Config
		cfg := baseConfig()
		cfg.AuthType = AuthTypeKubeConfig
		a := newTestExtension(t, cfg, zap.NewNop())
		a.newClient = func(c *Config) (kubernetes.Interface, error) {
			got = c
			return newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{})), nil
		}

		require.NoError(t, a.Start(t.Context(), componenttest.NewNopHost()))
		require.Same(t, cfg, got, "the client is built from the extension configuration")
		require.NoError(t, a.Shutdown(context.Background()))
	})

	t.Run("start reports a client error", func(t *testing.T) {
		t.Parallel()

		clientErr := errors.New("no kubeconfig")
		cfg := baseConfig()
		cfg.AuthType = AuthTypeKubeConfig
		a := newTestExtension(t, cfg, zap.NewNop())
		a.newClient = func(*Config) (kubernetes.Interface, error) { return nil, clientErr }

		require.ErrorIs(t, a.Start(t.Context(), componenttest.NewNopHost()), clientErr)
	})

	t.Run("shutdown without start", func(t *testing.T) {
		t.Parallel()

		a := newTestExtension(t, baseConfig(), zap.NewNop())
		require.NoError(t, a.Shutdown(context.Background()))
		require.NoError(t, a.Shutdown(context.Background()), "shutdown is repeatable")
	})

	t.Run("start reports a cache that cannot be built", func(t *testing.T) {
		t.Parallel()

		cfg := baseConfig()
		cfg.Cache.MaxEntries = 0
		a := newTestExtension(t, cfg, zap.NewNop())
		a.newClient = func(*Config) (kubernetes.Interface, error) {
			return newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{})), nil
		}

		require.Error(t, a.Start(t.Context(), componenttest.NewNopHost()))
		require.Nil(t, a.state.Load(), "a failed start leaves no state behind")
	})

	t.Run("a request after shutdown is rejected", func(t *testing.T) {
		t.Parallel()

		kubeClient := newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
			Authenticated: true,
			User:          authorizedUser,
		}))
		a, logs := newTestAuth(t, baseConfig(), kubeClient)
		require.NoError(t, a.Shutdown(context.Background()))

		ctx, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		requireSenderError(t, err, errUnavailable)
		require.Nil(t, client.FromContext(ctx).Auth)
		require.Empty(t, kubeClient.Actions(), "a shut down extension asks the API server nothing")

		require.Len(t, logs.All(), 1)
		fields := logs.All()[0].ContextMap()
		require.Equal(t, "error", fields["outcome"])
		require.Equal(t, "authenticator not running", fields["reason"])
	})

	// Start and Shutdown write the state while requests read it, so the two
	// must not race. This runs on real goroutines, not in a synctest bubble, so
	// that the race detector has threads to look at.
	t.Run("requests while the extension starts and shuts down", func(t *testing.T) {
		t.Parallel()

		kubeClient := newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
			Authenticated: true,
			User:          authorizedUser,
		}))
		a := newTestExtension(t, baseConfig(), zap.NewNop())
		a.newClient = func(*Config) (kubernetes.Interface, error) { return kubeClient, nil }

		var wg sync.WaitGroup
		errs := make([][]error, 8)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()

				for range 4 {
					_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
					errs[i] = append(errs[i], err)
				}
			}()
		}

		require.NoError(t, a.Start(t.Context(), componenttest.NewNopHost()))
		require.NoError(t, a.Shutdown(context.Background()))
		wg.Wait()

		for _, results := range errs {
			for _, err := range results {
				if err != nil {
					requireSenderError(t, err, errUnavailable,
						"a request is either served or fails closed")
				}
			}
		}
	})

	// A review that is still running must not keep a goroutine alive past the
	// shutdown, and the request that waits for it must not wait forever.
	t.Run("shutdown ends a review that is running", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			gate := newReviewGate()
			kubeClient := newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
				Authenticated: true,
				User:          authorizedUser,
			}))
			a, logs := newTestAuth(t, baseConfig(), gateReviews(kubeClient, gate, nil))

			results := make(chan error, 1)
			go func() {
				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				results <- err
			}()

			synctest.Wait()
			started := gate.started()
			require.Len(t, started, 1, "the review is running")

			require.NoError(t, a.Shutdown(context.Background()))
			requireSenderError(t, <-results, errUnavailable, "the request that waited fails closed")
			require.Len(t, logs.All(), 1)
			fields := logs.All()[0].ContextMap()
			require.Equal(t, "error", fields["outcome"])
			require.Equal(t, "authenticator shutting down", fields["reason"])

			synctest.Wait()
			require.Error(t, started[0].Err(), "the review ends with the extension")

			ctx, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
			requireSenderError(t, err, errUnavailable, "a request after the shutdown is rejected")
			require.Nil(t, client.FromContext(ctx).Auth)
			require.Len(t, logs.All(), 2)
			require.Equal(t, "authenticator not running", logs.All()[1].ContextMap()["reason"])
		})
	})
}

// TestSenderErrorTexts pins the only texts a sender ever sees. None of them
// carries anything from the request.
func TestSenderErrorTexts(t *testing.T) {
	t.Parallel()

	require.EqualError(t, errUnauthenticated, "authentication failed")
	require.EqualError(t, errUnavailable, "authentication service unavailable")
	require.EqualError(t, errDenied, "access denied")
	require.EqualError(t, errDestinationMissing, "destination header is missing")
	require.EqualError(t, errDestinationRepeated, "destination header is repeated")
	require.EqualError(t, errDestinationInvalid, "destination header is not valid")

	// A sender must not be able to tell a rate limit from an API server that
	// cannot be reached, so the two texts are the same.
	require.EqualError(t, errLimited, "authentication service unavailable")
	require.NotErrorIs(t, errLimited, errUnavailable, "they stay two errors in the extension")
}

// TestLoggedValue pins what a log line carries about a value that came from a
// header: the token removed, and a value longer than a Kubernetes name cut, so
// that a sender cannot fill the log with one request. A destination value is
// refused before it is logged when it is longer than that, but a fixed value
// of the configuration and a value that redaction made longer still reach
// here.
func TestLoggedValue(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		value    string
		token    string
		expected string
	}{
		{
			name:     "as long as a Kubernetes name",
			value:    strings.Repeat("a", 253),
			expected: strings.Repeat("a", 253),
		},
		{
			name:     "longer than a Kubernetes name",
			value:    strings.Repeat("a", 300),
			expected: strings.Repeat("a", 253) + truncatedMarker,
		},
		{
			name:     "the token is removed first",
			value:    strings.Repeat("a", 240) + testToken,
			token:    testToken,
			expected: strings.Repeat("a", 240) + redacted,
		},
		{
			name:  "a value the redaction made longer is cut",
			value: strings.Repeat(testToken, 30),
			token: testToken,
			// Every occurrence becomes the marker, which is longer than the
			// token of this case, so the text to log grew: 25 markers and the
			// first three characters of the next one are 253 characters.
			expected: strings.Repeat(redacted, 25) + "[RE" + truncatedMarker,
		},
		{
			name:     "characters are counted, not bytes",
			value:    strings.Repeat("\u00e9", 300),
			expected: strings.Repeat("\u00e9", 253) + truncatedMarker,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tt.expected, loggedValue(tt.value, tt.token))
		})
	}
}

func TestRedact(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		text     string
		token    string
		expected string
	}{
		{
			name:     "the token is replaced",
			text:     "token " + testToken + " is unknown",
			token:    testToken,
			expected: "token [REDACTED] is unknown",
		},
		{
			name:     "every occurrence is replaced",
			text:     testToken + " and " + testToken,
			token:    testToken,
			expected: "[REDACTED] and [REDACTED]",
		},
		{
			name:     "an empty token leaves the text unchanged",
			text:     "connection refused",
			token:    "",
			expected: "connection refused",
		},
		{
			name:     "a text without the token is unchanged",
			text:     "connection refused",
			token:    testToken,
			expected: "connection refused",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tt.expected, redact(tt.text, tt.token))
		})
	}
}

// TestSenderErrors drives the real Authenticate path for every case a sender
// is rejected for, and pins what a sender gets back: a gRPC status with the
// expected code, a message that is the fixed text of the case and nothing
// else, and no details. None of the texts the API server, the fake client or
// the request itself carried reaches the sender.
//
// TestNoCredentialLeak covers the same cases and looks at the logs and the
// metrics of them, so a case that is added here is added there as well.
func TestSenderErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		expected *statusError
		// run drives Authenticate the way the case happens and returns the
		// error the sender got.
		run func(t *testing.T) error
	}{
		{
			name:     "no token",
			expected: errUnauthenticated,
			run: func(t *testing.T) error {
				a, _ := newTestAuth(t, baseConfig(), newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{Authenticated: true})))

				_, err := a.Authenticate(requestContext(t), map[string][]string{})

				return err
			},
		},
		{
			name:     "malformed authorization header",
			expected: errUnauthenticated,
			run: func(t *testing.T) error {
				a, _ := newTestAuth(t, baseConfig(), newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{Authenticated: true})))

				_, err := a.Authenticate(requestContext(t), map[string][]string{"authorization": {"Basic " + testToken}})

				return err
			},
		},
		{
			// This is also what the token of a pod that was deleted since it
			// presented the token gives: the API server no longer knows it.
			name:     "token not authenticated by the API server",
			expected: errUnauthenticated,
			run: func(t *testing.T) error {
				a, _ := newTestAuth(t, baseConfig(), newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
					Authenticated: false,
					Error:         "unknown token " + testToken,
				})))

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))

				return err
			},
		},
		{
			name:     "token for another audience",
			expected: errUnauthenticated,
			run: func(t *testing.T) error {
				reviewStatus := authenticationv1.TokenReviewStatus{
					Authenticated: true,
					User:          authorizedUser,
					Audiences:     []string{"other"},
				}
				a, _ := newTestAuth(t, audienceConfig("otel-gateway"), newFakeClient(tokenReviewReactor(reviewStatus)))

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))

				return err
			},
		},
		{
			name:     "the TokenReview API call fails",
			expected: errUnavailable,
			run: func(t *testing.T) error {
				a, _ := newTestAuth(t, baseConfig(),
					newFakeClient(failingReactor(errors.New("connection refused for "+testToken))))

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))

				return err
			},
		},
		{
			name:     "the TokenReview call times out",
			expected: errUnavailable,
			run: func(t *testing.T) error {
				var result error
				synctest.Test(t, func(t *testing.T) {
					// The gate is never opened: the review ends with its own
					// timeout, as it does when the API server does not answer.
					gate := newReviewGate()
					kubeClient := newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{Authenticated: true}))
					a, _ := newTestAuth(t, baseConfig(), gateReviews(kubeClient, gate, nil))

					_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
					result = err
				})

				return result
			},
		},
		{
			name:     "access denied",
			expected: errDenied,
			run: func(t *testing.T) error {
				a, _, _ := newTestAuthz(t, ResourceAttributesConfig{
					Namespace: "team-a",
					Name:      "gateway",
				}, accessReviewReactor(authorizationv1.SubjectAccessReviewStatus{
					Denied: true,
					Reason: "no RoleBinding for " + authorizedUser.Username,
				}))

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))

				return err
			},
		},
		{
			name:     "the SubjectAccessReview API call fails",
			expected: errUnavailable,
			run: func(t *testing.T) error {
				a, _, _ := newTestAuthz(t, ResourceAttributesConfig{Namespace: "team-a"},
					failingReactor(errors.New("connection refused for "+authorizedUser.Username)))

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))

				return err
			},
		},
		{
			name:     "namespace header missing",
			expected: errDestinationMissing,
			run: func(t *testing.T) error {
				a, _, _ := newTestAuthz(t, ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}, allowAccess())

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))

				return err
			},
		},
		{
			name:     "name header repeated",
			expected: errDestinationRepeated,
			run: func(t *testing.T) error {
				a, _, _ := newTestAuthz(t, ResourceAttributesConfig{
					Namespace:      "team-a",
					NameFromHeader: "x-stream",
				}, allowAccess())

				sources := bearerHeader(testToken)
				sources["x-stream"] = []string{"do-not-leak-this-value", "another-value"}

				_, err := a.Authenticate(requestContext(t), sources)

				return err
			},
		},
		{
			name:     "destination header not valid",
			expected: errDestinationInvalid,
			run: func(t *testing.T) error {
				a, _, _ := newTestAuthz(t, ResourceAttributesConfig{
					NamespaceFromHeader: "x-tenant",
				}, allowAccess())

				sources := bearerHeader(testToken)
				sources["x-tenant"] = []string{"do-not-leak-this-value\n" + testToken}

				_, err := a.Authenticate(requestContext(t), sources)

				return err
			},
		},
		{
			name:     "rate limit reached",
			expected: errLimited,
			run: func(t *testing.T) error {
				cfg := baseConfig()
				cfg.Limits.ReviewsPerSecond = 1
				cfg.Limits.Burst = 1
				kubeClient := newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{Authenticated: true, User: authorizedUser}))
				a, _ := newTestAuth(t, cfg, kubeClient)

				_, err := a.Authenticate(requestContext(t), bearerHeader("token-a"))
				require.NoError(t, err, "the burst covers the first review")

				_, err = a.Authenticate(requestContext(t), bearerHeader("token-b"))

				return err
			},
		},
		{
			name:     "the extension is not running",
			expected: errUnavailable,
			run: func(t *testing.T) error {
				a := newTestExtension(t, baseConfig(), zap.NewNop())

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))

				return err
			},
		},
		{
			name:     "a review panics",
			expected: errUnavailable,
			run: func(t *testing.T) error {
				a, _ := newTestAuth(t, baseConfig(), newFakeClient(panicReactor("a bug in the review of "+testToken)))

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))

				return err
			},
		},
		{
			name:     "the caller's context is cancelled while a review runs",
			expected: errUnavailable,
			run: func(t *testing.T) error {
				var result error
				synctest.Test(t, func(t *testing.T) {
					gate := newReviewGate()
					kubeClient := newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
						Authenticated: true,
						User:          authorizedUser,
					}))
					a, _ := newTestAuth(t, baseConfig(), gateReviews(kubeClient, gate, nil))

					ctx, cancel := context.WithCancel(requestContext(t))
					defer cancel()

					results := make(chan error, 1)
					go func() {
						_, err := a.Authenticate(ctx, bearerHeader(testToken))
						results <- err
					}()

					synctest.Wait()
					require.Len(t, gate.started(), 1, "the review is running")

					cancel()
					result = <-results
				})

				return result
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := tt.run(t)
			requireSenderError(t, err, tt.expected)

			st, ok := status.FromError(err)
			require.True(t, ok, "the error is a gRPC status")
			require.Equal(t, tt.expected.GRPCStatus().Code(), st.Code())
			require.Equal(t, tt.expected.Error(), st.Message())
			require.Equal(t, tt.expected.Error(), err.Error())
			require.Empty(t, st.Details())

			for _, secret := range []string{
				testToken, authorizedUser.Username, "RoleBinding", "connection refused",
				"unknown token", "a bug in the review", "do-not-leak-this-value",
			} {
				require.NotContains(t, err.Error(), secret, "the sender text never carries %q", secret)
			}
		})
	}
}
