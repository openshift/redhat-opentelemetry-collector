// SPDX-License-Identifier: Apache-2.0

package k8sauthextension

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/client"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configauth"
	"go.opentelemetry.io/collector/config/confighttp"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.uber.org/zap"
)

// metadataContext returns the client details of a request whose receiver has
// include_metadata on: the metadata holds the headers of the request, and a
// pipeline forwards from it.
func metadataContext(t *testing.T, metadata map[string][]string) context.Context {
	t.Helper()

	return client.NewContext(t.Context(), client.Info{
		Addr:     &net.IPAddr{IP: net.IPv4(10, 0, 0, 1)},
		Metadata: client.NewMetadata(metadata),
	})
}

// TestTokenIsTheForwardedToken pins that the extension reviews the token a
// pipeline forwards. confighttp hands the extension the header map of the
// request itself and writes every name the receiver lists in
// auth::request_params into it from the URL query, after the client details
// were cloned from the headers; token passthrough forwards from those client
// details. A token that was never reviewed must not be forwarded, so the two
// must agree.
func TestTokenIsTheForwardedToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// metadata is the request metadata the receiver cloned from the headers.
		metadata map[string][]string
		// accepted says whether the request is let through.
		accepted bool
		// reason is the reason the line of a rejected request names.
		reason string
	}{
		{
			name:     "the metadata carries the token that was reviewed",
			metadata: map[string][]string{"authorization": {"Bearer " + testToken}},
			accepted: true,
		},
		{
			name:     "no metadata at all",
			metadata: nil,
			accepted: true,
		},
		{
			// The receiver has include_metadata, so the metadata was cloned
			// from the headers: no authorization header was there, and the
			// token the extension read came from the URL query alone.
			name:     "the metadata carries no authorization header",
			metadata: map[string][]string{"user-agent": {"otelcol/1.0"}},
			reason:   reasonTokenNotInMetadata,
		},
		{
			name:     "the metadata carries another token",
			metadata: map[string][]string{"authorization": {"Bearer other-token"}},
			reason:   reasonTokenNotForwarded,
		},
		{
			name:     "the metadata carries another scheme",
			metadata: map[string][]string{"authorization": {"Basic " + testToken}},
			reason:   reasonTokenNotForwarded,
		},
		{
			name: "the metadata carries two authorization values",
			metadata: map[string][]string{
				"authorization": {"Bearer " + testToken, "Bearer other-token"},
			},
			reason: reasonTokenNotForwarded,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
			a, logs := newTestAuth(t, baseConfig(), kubeClient)

			ctx, err := a.Authenticate(metadataContext(t, tt.metadata), bearerHeader(testToken))
			if tt.accepted {
				require.NoError(t, err)
				require.NotNil(t, client.FromContext(ctx).Auth)
				require.Empty(t, logs.All(), "an accepted request is not logged")

				return
			}

			requireSenderError(t, err, errUnauthenticated,
				"the sender does not learn which value was reviewed")
			require.Nil(t, client.FromContext(ctx).Auth)
			require.Empty(t, kubeClient.Actions(),
				"a token that is not the forwarded one costs no API call")

			entries := logs.All()
			require.Len(t, entries, 1)
			require.Equal(t, zap.WarnLevel, entries[0].Level)
			fields := entries[0].ContextMap()
			require.Equal(t, "unauthenticated", fields["outcome"])
			require.Equal(t, tt.reason, fields["reason"])
			for key, value := range fields {
				text, ok := value.(string)
				require.True(t, ok, "unexpected field value %v", value)
				require.NotContains(t, text, testToken, "field %q carries a token", key)
				require.NotContains(t, text, "other-token", "field %q carries a token", key)
			}
		})
	}
}

// TestDestinationIsTheForwardedValue pins that the access check asks about the
// destination value a pipeline forwards, for the same reason the token must be
// the forwarded one: a receiver's auth::request_params can replace the header
// value the client details were cloned from.
func TestDestinationIsTheForwardedValue(t *testing.T) {
	t.Parallel()

	// The metadata of every case carries the token of the request, so that the
	// destination is what the case is about: the token is checked first, by
	// the same rule.
	tests := []struct {
		name string
		// metadata is the request metadata besides the authorization header.
		metadata map[string][]string
		accepted bool
		// reason is the reason the line of a rejected request names.
		reason string
	}{
		{
			name:     "the metadata carries the destination that was checked",
			metadata: map[string][]string{"x-tenant": {"team-beta"}},
			accepted: true,
		},
		{
			name:     "the key of the metadata differs in case",
			metadata: map[string][]string{"X-Tenant": {"team-beta"}},
			accepted: true,
		},
		{
			// The destination the extension read came from the URL query
			// alone, so a headers setter with a default_value would forward
			// something else.
			name:     "the metadata carries no destination header",
			metadata: map[string][]string{"user-agent": {"otelcol/1.0"}},
			reason:   reasonDestinationNotInMetadata,
		},
		{
			name:     "the metadata carries another destination",
			metadata: map[string][]string{"x-tenant": {"team-gamma"}},
			reason:   reasonDestinationNotForwarded,
		},
		{
			name:     "the metadata carries two destinations",
			metadata: map[string][]string{"x-tenant": {"team-beta", "team-gamma"}},
			reason:   reasonDestinationNotForwarded,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a, logs, kubeClient := newTestAuthz(t, ResourceAttributesConfig{
				NamespaceFromHeader: "x-tenant",
			}, allowAccess())

			sources := bearerHeader(testToken)
			sources["x-tenant"] = []string{"team-beta"}

			metadata := map[string][]string{"authorization": {"Bearer " + testToken}}
			for key, values := range tt.metadata {
				metadata[key] = values
			}

			ctx, err := a.Authenticate(metadataContext(t, metadata), sources)
			if tt.accepted {
				require.NoError(t, err)
				require.Equal(t, "team-beta", client.FromContext(ctx).Auth.GetAttribute("authorized.namespace"))
				require.Empty(t, logs.All(), "an accepted request is not logged")

				return
			}

			requireSenderError(t, err, errDestinationRepeated,
				"which value the check would be about is not certain")
			require.Nil(t, client.FromContext(ctx).Auth)
			require.Empty(t, accessReviewSpecs(t, kubeClient),
				"a destination that is not the forwarded one costs no access review")

			entries := logs.All()
			require.Len(t, entries, 1)
			fields := entries[0].ContextMap()
			require.Equal(t, "denied", fields["outcome"])
			require.Equal(t, tt.reason, fields["reason"])
			require.Equal(t, "x-tenant", fields["header"], "the line names the header of the rule")
			require.Equal(t, authorizedUser.Username, fields["user"])
			require.NotContains(t, fields, "namespace", "neither of the two values is logged")
			for key, value := range fields {
				text, ok := value.(string)
				require.True(t, ok, "unexpected field value %v", value)
				require.NotContains(t, text, "team-beta", "field %q carries a destination value", key)
				require.NotContains(t, text, "team-gamma", "field %q carries a destination value", key)
			}
		})
	}
}

// TestForwardedValueIsCheckedBeforeTheCache pins that the comparison is made
// for every request: an answer the cache holds about the token or about the
// destination must not carry a request whose metadata disagrees.
func TestForwardedValueIsCheckedBeforeTheCache(t *testing.T) {
	t.Parallel()

	t.Run("the token", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
		a, _ := newTestAuthClock(t, baseConfig(), kubeClient, clock)

		agreeing := metadataContext(t, map[string][]string{"authorization": {"Bearer " + testToken}})
		_, err := a.Authenticate(agreeing, bearerHeader(testToken))
		require.NoError(t, err)
		require.Len(t, tokenReviewSpecs(t, kubeClient), 1)

		other := metadataContext(t, map[string][]string{"authorization": {"Bearer other-token"}})
		_, err = a.Authenticate(other, bearerHeader(testToken))
		requireSenderError(t, err, errUnauthenticated, "the cached answer does not carry this request")
		require.Len(t, tokenReviewSpecs(t, kubeClient), 1, "and costs no second review")
	})

	t.Run("the destination", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		kubeClient := authzClient(allowAccess())
		cfg := authzConfig(accessAttributesConfig(ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}))
		a, _ := newTestAuthClock(t, cfg, kubeClient, clock)

		sources := bearerHeader(testToken)
		sources["x-tenant"] = []string{"team-beta"}

		token := []string{"Bearer " + testToken}
		agreeing := metadataContext(t, map[string][]string{
			"authorization": token,
			"x-tenant":      {"team-beta"},
		})
		_, err := a.Authenticate(agreeing, sources)
		require.NoError(t, err)
		require.Len(t, accessReviewSpecs(t, kubeClient), 1)

		other := metadataContext(t, map[string][]string{
			"authorization": token,
			"x-tenant":      {"team-gamma"},
		})
		_, err = a.Authenticate(other, sources)
		requireSenderError(t, err, errDestinationRepeated, "the cached decision does not carry this request")
		require.Len(t, accessReviewSpecs(t, kubeClient), 1, "and costs no second review")
	})
}

// TestQueryOnlyTokenOnAHeaderlessRequestIsTheKnownResidual pins the one kind
// of request that gets through the rule of metadataCheck, so that a change of
// this behaviour is a conscious one and not a surprise.
//
// The rule reads client details without a single key as those of a receiver
// that forwards nothing, which is right for a receiver without
// include_metadata. But confighttp builds those client details from r.Header
// plus r.Host, and Go's HTTP server does not keep every field the sender sent
// in r.Header: it removes Host, Transfer-Encoding and Trailer, among others. A
// request that carries no field the server keeps therefore arrives with empty
// client details although include_metadata is on. Its chunked body still
// reaches the receiver, so this is not a request without data; the OTLP
// receiver of the collector answers 415 without a Content-Type, and a
// Content-Type is a field the server keeps, but the zipkin and the
// webhookevent receiver of this distribution take a body without one.
//
// What is asserted below is today's behaviour, not a wish: the request is
// accepted, the token the URL query carried is reviewed, and the receiver gets
// the body with nothing forwarded for the authorization header. The protection
// that really covers this is the receiver's auth::request_params not naming
// the authorization header at all, which the README says.
func TestQueryOnlyTokenOnAHeaderlessRequestIsTheKnownResidual(t *testing.T) {
	t.Parallel()

	kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
	a, logs := newTestAuth(t, baseConfig(), kubeClient)
	url, seen := receiverServer(t, a, "Authorization")

	// An empty Host, a chunked body, and no header field the server keeps.
	status := sendRawRequest(t, url, "POST /?Authorization=Bearer+"+testToken+" HTTP/1.1\r\n"+
		"Host:\r\n"+
		"Transfer-Encoding: chunked\r\n"+
		"\r\n"+
		"5\r\nspans\r\n0\r\n\r\n")

	require.Equal(t, http.StatusOK, status, "the request is accepted today")
	require.True(t, seen.called, "and reaches the receiver")
	require.Equal(t, "spans", seen.body, "with its body, so it is a request that carries data")
	require.Empty(t, seen.metadataKeys,
		"the client details have no key, although include_metadata is on")
	require.Empty(t, seen.authorization,
		"so nothing of the authorization header is forwarded")
	require.Empty(t, logs.All(), "an accepted request is not logged")

	specs := tokenReviewSpecs(t, kubeClient)
	require.Len(t, specs, 1, "the token the URL query carried was reviewed")
	require.Equal(t, testToken, specs[0].Token)
}

// TestGRPCRequestIsCheckedAsItIs pins that the rule costs a gRPC sender
// nothing. configgrpc has no request parameters: it hands the authenticator
// the incoming metadata of the call itself, and, with include_metadata, puts
// a copy of that same metadata in the client details (see
// config/configgrpc/configgrpc.go of opentelemetry-collector v0.163.0). So
// every value the extension reads is in the client details, with the value it
// read, and neither half of the rule can fire.
func TestGRPCRequestIsCheckedAsItIs(t *testing.T) {
	t.Parallel()

	a, logs, kubeClient := newTestAuthz(t, ResourceAttributesConfig{
		NamespaceFromHeader: "x-tenant",
	}, allowAccess())

	// The headers of a gRPC call, as the interceptors of configgrpc pass them:
	// the same keys to the authenticator and into the client details.
	headers := map[string][]string{
		"authorization": {"Bearer " + testToken},
		"x-tenant":      {"team-beta"},
		"content-type":  {"application/grpc"},
		"user-agent":    {"grpc-go/1.84.0"},
		":authority":    {"gateway:4317"},
	}

	ctx, err := a.Authenticate(metadataContext(t, headers), headers)
	require.NoError(t, err)
	require.Equal(t, "team-beta", client.FromContext(ctx).Auth.GetAttribute(attrAuthorizedNamespace))
	require.Empty(t, logs.All(), "an accepted request is not logged")

	specs := accessReviewSpecs(t, kubeClient)
	require.Len(t, specs, 1)
	require.Equal(t, "team-beta", specs[0].ResourceAttributes.Namespace)
}

// authExtensionID is the extension the receiver of the server tests
// authenticates with.
var authExtensionID = component.MustNewID("k8s_auth")

// forwarded is what the receiver behind the authenticator saw: the request
// metadata a pipeline forwards from, and the destination the access check
// allowed. One request is made per server, so no two goroutines write it.
type forwarded struct {
	// called reports whether the request reached the receiver at all.
	called bool
	// authorization and tenant are the values a headers setter or token
	// passthrough would forward.
	authorization []string
	tenant        []string
	// metadataKeys are every key the client details of the request carried.
	metadataKeys []string
	// body is what the receiver read of the request body.
	body string
	// authorizedNamespace is the destination attribute of the request.
	authorizedNamespace any
}

// receiverServer runs the HTTP server of a receiver that authenticates with a
// and lists requestParams in auth::request_params. include_metadata is on, as
// it is for a receiver whose pipeline forwards the identity of the sender.
//
// It is built the way the tests of confighttp build a server with an
// authenticator, and served on a listener of its own, so that the tests send
// real requests through the real interceptors of the receiver.
func receiverServer(t *testing.T, a *k8sAuth, requestParams ...string) (string, *forwarded) {
	t.Helper()

	return receiverServerWithMetadata(t, a, true, requestParams...)
}

// receiverServerWithMetadata is receiverServer with include_metadata in the
// hand of the test: a receiver without it forwards nothing of a request, so
// the extension checks its headers alone.
func receiverServerWithMetadata(
	t *testing.T,
	a *k8sAuth,
	includeMetadata bool,
	requestParams ...string,
) (string, *forwarded) {
	t.Helper()

	seen := &forwarded{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := client.FromContext(r.Context())
		seen.called = true
		seen.authorization = info.Metadata.Get("authorization")
		seen.tenant = info.Metadata.Get("x-tenant")
		seen.metadataKeys = slices.Sorted(info.Metadata.Keys())
		if info.Auth != nil {
			seen.authorizedNamespace = info.Auth.GetAttribute(attrAuthorizedNamespace)
		}
		if body, err := io.ReadAll(r.Body); err == nil {
			seen.body = string(body)
		}
		w.WriteHeader(http.StatusOK)
	})

	sc := confighttp.ServerConfig{
		IncludeMetadata: includeMetadata,
		Auth: configoptional.Some(confighttp.AuthConfig{
			RequestParameters: requestParams,
			Config:            configauth.Config{AuthenticatorID: authExtensionID},
		}),
	}
	server, err := sc.ToServer(
		t.Context(),
		map[component.ID]component.Component{authExtensionID: a},
		componenttest.NewNopTelemetrySettings(),
		handler,
	)
	require.NoError(t, err)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	served := make(chan struct{})
	go func() {
		defer close(served)

		// Shutdown closes the listener, which is what ends this.
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		require.NoError(t, server.Shutdown(context.Background()))
		<-served
	})

	return "http://" + listener.Addr().String(), seen
}

// sendRawRequest sends raw as the bytes of one request to a receiver and
// returns its status. It writes the request itself, rather than letting
// net/http build it, so that a test can send a request with header fields that
// no client of net/http would leave out.
func sendRawRequest(t *testing.T, url, raw string) int {
	t.Helper()

	conn, err := net.Dial("tcp", strings.TrimPrefix(url, "http://"))
	require.NoError(t, err)
	defer func() {
		require.NoError(t, conn.Close())
	}()

	_, err = conn.Write([]byte(raw))
	require.NoError(t, err)

	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, response.Body.Close())
	}()

	return response.StatusCode
}

// sendRequest sends one request to a receiver and returns its status and body.
// Keep-alive is off, so that nothing of the connection outlives the request.
func sendRequest(t *testing.T, url string, header http.Header) (int, string) {
	t.Helper()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, http.NoBody)
	require.NoError(t, err)
	request.Header = header

	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()

	response, err := (&http.Client{Transport: transport}).Do(request)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, response.Body.Close())
	}()

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)

	return response.StatusCode, string(body)
}

// TestRequestParameterCannotReplaceAHeader is the demonstration of F1 through
// the real HTTP server of a receiver: a receiver that lists a header the
// extension reads in auth::request_params lets a sender put a value in the URL
// query. confighttp writes the query value into the map it hands the
// authenticator, over a header of the same name and otherwise beside the
// headers, after the client details were cloned from the headers. So the
// extension would check a value that nothing forwards, whether the sender sent
// a header of that name or not. Every such request is rejected, and no review
// is spent on it.
//
// A request whose value really arrived as a header is accepted, and so is a
// request to a receiver without include_metadata: nothing of such a request is
// forwarded, so there is nothing the checked value could disagree with.
func TestRequestParameterCannotReplaceAHeader(t *testing.T) {
	t.Parallel()

	t.Run("a destination in the query is rejected", func(t *testing.T) {
		t.Parallel()

		a, _, kubeClient := newTestAuthz(t, ResourceAttributesConfig{
			NamespaceFromHeader: "X-Tenant",
		}, allowAccess())
		url, seen := receiverServer(t, a, "X-Tenant")

		status, body := sendRequest(t, url+"?X-Tenant=team-gamma", http.Header{
			"Authorization": {"Bearer " + testToken},
			"X-Tenant":      {"team-beta"},
		})
		require.Equal(t, http.StatusUnauthorized, status)
		require.Equal(t, errDestinationRepeated.Error()+"\n", body,
			"the sender gets the fixed text of the case")
		require.False(t, seen.called, "the request did not reach the receiver")

		require.Empty(t, accessReviewSpecs(t, kubeClient),
			"no access review was made about the value the query carried")
	})

	t.Run("a token in the query is rejected", func(t *testing.T) {
		t.Parallel()

		kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
		a, _ := newTestAuth(t, baseConfig(), kubeClient)
		url, seen := receiverServer(t, a, "Authorization")

		status, body := sendRequest(t, url+"?Authorization=Bearer+query-token", http.Header{
			"Authorization": {"Bearer " + testToken},
		})
		require.Equal(t, http.StatusUnauthorized, status)
		require.Equal(t, errUnauthenticated.Error()+"\n", body)
		require.False(t, seen.called)

		require.Empty(t, kubeClient.Actions(),
			"no token review was made about the token the query carried")
	})

	t.Run("a destination the query alone carries is rejected", func(t *testing.T) {
		t.Parallel()

		a, _, kubeClient := newTestAuthz(t, ResourceAttributesConfig{
			NamespaceFromHeader: "X-Tenant",
		}, allowAccess())
		url, seen := receiverServer(t, a, "X-Tenant")

		// No X-Tenant header, so the metadata the receiver cloned carries none
		// either: a headers setter with a from_context and a default_value
		// would forward that default and not the value of the query.
		status, body := sendRequest(t, url+"?X-Tenant=team-gamma", http.Header{
			"Authorization": {"Bearer " + testToken},
		})
		require.Equal(t, http.StatusUnauthorized, status)
		require.Equal(t, errDestinationRepeated.Error()+"\n", body,
			"the sender gets the fixed text of the case")
		require.False(t, seen.called, "the request did not reach the receiver")

		require.Empty(t, accessReviewSpecs(t, kubeClient),
			"no access review was made about the value the query carried")
	})

	t.Run("a token the query alone carries is rejected", func(t *testing.T) {
		t.Parallel()

		kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
		a, _ := newTestAuth(t, baseConfig(), kubeClient)
		url, seen := receiverServer(t, a, "Authorization")

		status, body := sendRequest(t, url+"?Authorization=Bearer+query-token", http.Header{})
		require.Equal(t, http.StatusUnauthorized, status)
		require.Equal(t, errUnauthenticated.Error()+"\n", body)
		require.False(t, seen.called)

		require.Empty(t, kubeClient.Actions(),
			"no token review was made about the token the query carried")
	})

	t.Run("a request that carries the header alone is accepted", func(t *testing.T) {
		t.Parallel()

		a, _, kubeClient := newTestAuthz(t, ResourceAttributesConfig{
			NamespaceFromHeader: "X-Tenant",
		}, allowAccess())
		url, seen := receiverServer(t, a, "X-Tenant")

		status, _ := sendRequest(t, url, http.Header{
			"Authorization": {"Bearer " + testToken},
			"X-Tenant":      {"team-beta"},
		})
		require.Equal(t, http.StatusOK, status)
		require.True(t, seen.called, "the request reached the receiver")

		require.Equal(t, []string{"Bearer " + testToken}, seen.authorization,
			"the token that was reviewed is the token a pipeline forwards")
		require.Equal(t, []string{"team-beta"}, seen.tenant,
			"and the destination that was checked is the one it forwards")
		require.Equal(t, "team-beta", seen.authorizedNamespace)

		specs := accessReviewSpecs(t, kubeClient)
		require.Len(t, specs, 1)
		require.Equal(t, "team-beta", specs[0].ResourceAttributes.Namespace)
	})

	t.Run("a header and a query that carry the same value are accepted", func(t *testing.T) {
		t.Parallel()

		a, _, kubeClient := newTestAuthz(t, ResourceAttributesConfig{
			NamespaceFromHeader: "X-Tenant",
		}, allowAccess())
		url, seen := receiverServer(t, a, "X-Tenant")

		status, _ := sendRequest(t, url+"?X-Tenant=team-beta", http.Header{
			"Authorization": {"Bearer " + testToken},
			"X-Tenant":      {"team-beta"},
		})
		require.Equal(t, http.StatusOK, status)
		require.True(t, seen.called, "the request reached the receiver")
		require.Equal(t, []string{"team-beta"}, seen.tenant,
			"the value the query carried is the value the header carried")
		require.Equal(t, "team-beta", seen.authorizedNamespace)

		specs := accessReviewSpecs(t, kubeClient)
		require.Len(t, specs, 1)
		require.Equal(t, "team-beta", specs[0].ResourceAttributes.Namespace)
	})

	t.Run("a token in the header and the same token in the query is accepted", func(t *testing.T) {
		t.Parallel()

		kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
		a, _ := newTestAuth(t, baseConfig(), kubeClient)
		url, seen := receiverServer(t, a, "Authorization")

		status, _ := sendRequest(t, url+"?Authorization=Bearer+"+testToken, http.Header{
			"Authorization": {"Bearer " + testToken},
		})
		require.Equal(t, http.StatusOK, status)
		require.True(t, seen.called, "the request reached the receiver")
		require.Equal(t, []string{"Bearer " + testToken}, seen.authorization,
			"the token that was reviewed is the token a pipeline forwards")

		specs := tokenReviewSpecs(t, kubeClient)
		require.Len(t, specs, 1)
		require.Equal(t, testToken, specs[0].Token)
	})

	t.Run("a receiver without include_metadata accepts the query value", func(t *testing.T) {
		t.Parallel()

		a, _, kubeClient := newTestAuthz(t, ResourceAttributesConfig{
			NamespaceFromHeader: "X-Tenant",
		}, allowAccess())
		url, seen := receiverServerWithMetadata(t, a, false, "X-Tenant")

		// Such a receiver leaves the client details without metadata, so
		// nothing of the request is forwarded and nothing can disagree with
		// the value the access check was about.
		status, _ := sendRequest(t, url+"?X-Tenant=team-gamma", http.Header{
			"Authorization": {"Bearer " + testToken},
		})
		require.Equal(t, http.StatusOK, status)
		require.True(t, seen.called, "the request reached the receiver")
		require.Empty(t, seen.tenant, "the receiver forwards no metadata of the request")
		require.Equal(t, "team-gamma", seen.authorizedNamespace)

		specs := accessReviewSpecs(t, kubeClient)
		require.Len(t, specs, 1)
		require.Equal(t, "team-gamma", specs[0].ResourceAttributes.Namespace)
	})
}
