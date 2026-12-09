// SPDX-License-Identifier: Apache-2.0

package k8sauthextension

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/confmap/confmaptest"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/metric/metricdata/metricdatatest"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/grpc/status"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	k8stesting "k8s.io/client-go/testing"

	"github.com/openshift/redhat-opentelemetry-collector/extension/k8sauthextension/internal/metadatatest"
)

// The names the collector exports the metrics of the extension under.
const (
	requestsMetric        = "otelcol_extension_k8s_auth_requests"
	cacheHitsMetric       = "otelcol_extension_k8s_auth_cache_hits"
	cacheMissesMetric     = "otelcol_extension_k8s_auth_cache_misses"
	apiCallDurationMetric = "otelcol_extension_k8s_auth_api_call_duration"
)

// newTestTelemetry returns the internal telemetry of a test. Its provider is
// shut down with the test, so that nothing of it is left behind.
func newTestTelemetry(t *testing.T) *componenttest.Telemetry {
	t.Helper()

	tt := componenttest.NewTelemetry()
	t.Cleanup(func() {
		require.NoError(t, tt.Shutdown(context.Background()))
	})

	return tt
}

// newMeteredExtension returns an unstarted extension whose internal metrics tt
// records.
func newMeteredExtension(t *testing.T, cfg *Config, logger *zap.Logger, tt *componenttest.Telemetry) *k8sAuth {
	t.Helper()

	return buildTestExtension(t, cfg, logger, metadatatest.NewSettings(tt))
}

// newMeteredAuth is newTestAuthClock with the internal metrics recorded.
func newMeteredAuth(
	t *testing.T,
	cfg *Config,
	kubeClient kubernetes.Interface,
	clock *fakeClock,
) (*k8sAuth, *observer.ObservedLogs, *componenttest.Telemetry) {
	t.Helper()

	tt := newTestTelemetry(t)
	core, logs := observer.New(zap.DebugLevel)
	a := newMeteredExtension(t, cfg, zap.New(core), tt)
	startTestAuth(t, a, kubeClient, clock, logs)

	return a, logs, tt
}

// startTestAuthKeepingLogs starts a with the client of the test and leaves the
// start-up line in the observed logs, so that a test can read it.
func startTestAuthKeepingLogs(t *testing.T, a *k8sAuth, kubeClient kubernetes.Interface) {
	t.Helper()

	a.newClient = func(*Config) (kubernetes.Interface, error) { return kubeClient, nil }
	require.NoError(t, a.Start(t.Context(), componenttest.NewNopHost()))
	t.Cleanup(func() {
		require.NoError(t, a.Shutdown(context.Background()))
	})
}

// headerDestination is the access check of the metric tests: the namespace comes
// from a header, so that a request names its own destination.
func headerDestination() *Config {
	return authzConfig(accessAttributesConfig(ResourceAttributesConfig{NamespaceFromHeader: "x-tenant"}))
}

// withOneReview returns cfg with room for a single review, which is how a test
// reaches the rate limit.
func withOneReview(cfg *Config) *Config {
	cfg.Limits.ReviewsPerSecond = 1
	cfg.Limits.Burst = 1

	return cfg
}

// advancingReactor moves the clock by d and then answers with next, which is
// how a test gives an API call a duration.
func advancingReactor(clock *fakeClock, d time.Duration, next k8stesting.ReactionFunc) k8stesting.ReactionFunc {
	return func(action k8stesting.Action) (bool, runtime.Object, error) {
		clock.advance(d)

		return next(action)
	}
}

// testInstanceID is the component ID of the extension the metric tests build:
// the one metadatatest.NewSettings gives an instance that the configuration
// does not name.
const testInstanceID = "k8s_auth"

// outcomePoint is the point of the request counter for one outcome of the
// instance the metric tests build.
func outcomePoint(o outcome, value int64) metricdata.DataPoint[int64] {
	return instanceOutcomePoint(testInstanceID, o, value)
}

// instanceOutcomePoint is the point of the request counter for one outcome of
// one instance of the extension.
func instanceOutcomePoint(id string, o outcome, value int64) metricdata.DataPoint[int64] {
	return metricdata.DataPoint[int64]{
		Attributes: attribute.NewSet(
			attribute.String(componentIDAttribute, id),
			attribute.String(outcomeAttribute, string(o)),
		),
		Value: value,
	}
}

// reviewPoint is the point of a cache counter for one kind of review of the
// instance the metric tests build.
func reviewPoint(kind reviewKind, value int64) metricdata.DataPoint[int64] {
	return instanceReviewPoint(testInstanceID, kind, value)
}

// instanceReviewPoint is the point of a cache counter for one kind of review of
// one instance of the extension.
func instanceReviewPoint(id string, kind reviewKind, value int64) metricdata.DataPoint[int64] {
	return metricdata.DataPoint[int64]{
		Attributes: attribute.NewSet(
			attribute.String(componentIDAttribute, id),
			attribute.String(reviewAttribute, string(kind)),
		),
		Value: value,
	}
}

// durationPoint is the point of the API call histogram for one kind of review
// of the instance the metric tests build. Its value is not pinned here: the
// callers of this helper assert the shape of the metric alone.
func durationPoint(kind reviewKind) metricdata.HistogramDataPoint[float64] {
	return metricdata.HistogramDataPoint[float64]{
		Attributes: attribute.NewSet(
			attribute.String(componentIDAttribute, testInstanceID),
			attribute.String(reviewAttribute, string(kind)),
		),
	}
}

// requireOutcomes asserts that the request counter holds exactly points. The
// value of every point is pinned, so an increment that is missing or made twice
// fails here.
func requireOutcomes(t *testing.T, tt *componenttest.Telemetry, points ...metricdata.DataPoint[int64]) {
	t.Helper()

	metadatatest.AssertEqualExtensionK8sAuthRequests(t, tt, points, metricdatatest.IgnoreTimestamp())
}

// requireNoMetric asserts that the extension recorded nothing under name. An
// instrument that was never used has no metric at all.
func requireNoMetric(t *testing.T, tt *componenttest.Telemetry, name string) {
	t.Helper()

	_, err := tt.GetMetric(name)
	require.Error(t, err, "no point was expected for %s", name)
}

// durationPoints returns the points of the API call duration histogram.
func durationPoints(t *testing.T, tt *componenttest.Telemetry) []metricdata.HistogramDataPoint[float64] {
	t.Helper()

	got, err := tt.GetMetric(apiCallDurationMetric)
	require.NoError(t, err)
	histogram, ok := got.Data.(metricdata.Histogram[float64])
	require.True(t, ok, "unexpected aggregation %T", got.Data)

	return histogram.DataPoints
}

// requireDurations asserts that the extension timed exactly one API call per
// kind of review in want, each of them with the duration want holds.
func requireDurations(t *testing.T, tt *componenttest.Telemetry, want map[reviewKind]time.Duration) {
	t.Helper()

	points := durationPoints(t, tt)
	require.Len(t, points, len(want))
	for _, point := range points {
		instance, ok := point.Attributes.Value(componentIDAttribute)
		require.True(t, ok, "the point names the instance it came from")
		require.Equal(t, testInstanceID, instance.AsString())
		kind, ok := point.Attributes.Value(reviewAttribute)
		require.True(t, ok, "the point names the review it is about")
		taken, expected := want[reviewKind(kind.AsString())]
		require.True(t, expected, "unexpected point for review %q", kind.AsString())
		require.Equal(t, uint64(1), point.Count, "one call is one point")
		require.InDelta(t, taken.Seconds(), point.Sum, 1e-9, "the call of review %q", kind.AsString())
	}
}

// meteredInstance returns a started extension with the component ID id whose
// internal metrics tt records, so that one test can run two instances of the
// extension that write into the same metrics.
func meteredInstance(
	t *testing.T,
	tt *componenttest.Telemetry,
	id component.ID,
	cfg *Config,
	kubeClient kubernetes.Interface,
	clock *fakeClock,
) *k8sAuth {
	t.Helper()

	set := metadatatest.NewSettings(tt)
	set.ID = id
	core, logs := observer.New(zap.DebugLevel)
	a := buildTestExtension(t, cfg, zap.New(core), set)
	startTestAuth(t, a, kubeClient, clock, logs)

	return a
}

// TestMetricsNameTheInstance pins that every point of every metric names the
// instance of the extension it came from. One collector can run several
// instances (k8s_auth/authn and k8s_auth/tenant, for example), and without the
// instance in the points their requests, cache lookups and API calls would all
// be one series.
func TestMetricsNameTheInstance(t *testing.T) {
	t.Parallel()

	const (
		authn  = "k8s_auth/authn"
		tenant = "k8s_auth/tenant"
	)

	tt := newTestTelemetry(t)

	// Each instance has a client and a cache of its own, so the second request
	// of the first instance is the only one that an answer of the cache carries.
	first := meteredInstance(t, tt, component.MustNewIDWithName("k8s_auth", "authn"), baseConfig(),
		newFakeClient(tokenReviewReactor(authenticatedStatus())), newFakeClock())
	second := meteredInstance(t, tt, component.MustNewIDWithName("k8s_auth", "tenant"), baseConfig(),
		newFakeClient(tokenReviewReactor(authenticatedStatus())), newFakeClock())

	for range 2 {
		_, err := first.Authenticate(requestContext(t), bearerHeader(testToken))
		require.NoError(t, err)
	}
	_, err := second.Authenticate(requestContext(t), bearerHeader(testToken))
	require.NoError(t, err)

	// The counts are per instance, not summed: the first instance accepted two
	// requests and the second one.
	metadatatest.AssertEqualExtensionK8sAuthRequests(t, tt, []metricdata.DataPoint[int64]{
		instanceOutcomePoint(authn, outcomeAccepted, 2),
		instanceOutcomePoint(tenant, outcomeAccepted, 1),
	}, metricdatatest.IgnoreTimestamp())
	metadatatest.AssertEqualExtensionK8sAuthCacheMisses(t, tt, []metricdata.DataPoint[int64]{
		instanceReviewPoint(authn, tokenReviewKind, 1),
		instanceReviewPoint(tenant, tokenReviewKind, 1),
	}, metricdatatest.IgnoreTimestamp())
	metadatatest.AssertEqualExtensionK8sAuthCacheHits(t, tt, []metricdata.DataPoint[int64]{
		instanceReviewPoint(authn, tokenReviewKind, 1),
	}, metricdatatest.IgnoreTimestamp())

	// One API call each, under the instance that made it.
	points := durationPoints(t, tt)
	require.Len(t, points, 2)
	counted := map[string]uint64{}
	for _, point := range points {
		instance, ok := point.Attributes.Value(componentIDAttribute)
		require.True(t, ok, "the point names the instance it came from")
		kind, ok := point.Attributes.Value(reviewAttribute)
		require.True(t, ok)
		require.Equal(t, string(tokenReviewKind), kind.AsString())
		counted[instance.AsString()] += point.Count
	}
	require.Equal(t, map[string]uint64{authn: 1, tenant: 1}, counted)
}

// TestInstanceOfAnUnnamedExtension pins the value of the instance attribute of
// an extension the configuration does not name: the type alone, as the
// collector writes a component ID that has no name.
func TestInstanceOfAnUnnamedExtension(t *testing.T) {
	t.Parallel()

	tt := newTestTelemetry(t)
	a := meteredInstance(t, tt, component.MustNewID("k8s_auth"), baseConfig(),
		newFakeClient(tokenReviewReactor(authenticatedStatus())), newFakeClock())

	_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
	require.NoError(t, err)

	requireOutcomes(t, tt, outcomePoint(outcomeAccepted, 1))
}

// declaredEnum returns the values the metadata.yaml of the extension declares
// as the enum of one attribute. That file is the declaration of record: it is
// what documentation.md is generated from, so it is what an operator reads.
func declaredEnum(t *testing.T, attribute string) []string {
	t.Helper()

	conf, err := confmaptest.LoadConf("metadata.yaml")
	require.NoError(t, err)

	declared, ok := conf.Get("attributes::" + attribute + "::enum").([]any)
	require.True(t, ok, "metadata.yaml declares no enum for the %q attribute", attribute)

	values := make([]string, 0, len(declared))
	for _, value := range declared {
		text, ok := value.(string)
		require.True(t, ok, "the enum of %q holds a %T", attribute, value)
		values = append(values, text)
	}

	return values
}

// TestMeasurementOptionsCoverEveryValue pins that the options an instance
// builds once cover every outcome and every review kind there is, and that
// "every" means the enum the metadata.yaml of the extension declares: the
// values are compared both ways, so a value that is only in the code and a
// value that is only in the metadata both fail here.
//
// A value the options miss is still measured, with an option built for it on
// the spot, so a request never fails over this; it costs an attribute set per
// measurement, which is what this test is here to prevent.
func TestMeasurementOptionsCoverEveryValue(t *testing.T) {
	t.Parallel()

	options := newMeasurementOptions(component.MustNewIDWithName("k8s_auth", "authn"))

	outcomes := make([]string, 0, len(allOutcomes))
	for _, o := range allOutcomes {
		outcomes = append(outcomes, string(o))
		require.Contains(t, options.outcomes, o, "outcome %q has no option of its own", o)
	}
	require.ElementsMatch(t, declaredEnum(t, "outcome"), outcomes,
		"allOutcomes and the outcome enum of metadata.yaml declare the same values")

	kinds := make([]string, 0, len(allReviewKinds))
	for _, kind := range allReviewKinds {
		kinds = append(kinds, string(kind))
		require.Contains(t, options.reviews, kind, "review kind %q has no option of its own", kind)
	}
	require.ElementsMatch(t, declaredEnum(t, "review"), kinds,
		"allReviewKinds and the review enum of metadata.yaml declare the same values")
}

// TestMeasurementOptionsOfAnUnknownValue pins the fallback of the two
// accessors: a value that has no option of its own is still measured with the
// instance and with its own value, rather than with a nil measurement option,
// which would panic while a request is served.
func TestMeasurementOptionsOfAnUnknownValue(t *testing.T) {
	t.Parallel()

	const instance = "k8s_auth/authn"
	options := newMeasurementOptions(component.MustNewIDWithName("k8s_auth", "authn"))

	tests := []struct {
		name string
		// option is the measurement option the accessor gave for a value it
		// has none of its own for.
		option metric.MeasurementOption
		// expected is the attribute set that option must carry.
		expected attribute.Set
	}{
		{
			name:   "an outcome that was added without an option",
			option: options.forOutcome(outcome("invented")),
			expected: attribute.NewSet(
				attribute.String(componentIDAttribute, instance),
				attribute.String(outcomeAttribute, "invented"),
			),
		},
		{
			name:   "a review kind that was added without an option",
			option: options.forReview(reviewKind("invented")),
			expected: attribute.NewSet(
				attribute.String(componentIDAttribute, instance),
				attribute.String(reviewAttribute, "invented"),
			),
		},
		{
			name:   "an outcome that has an option is unaffected",
			option: options.forOutcome(outcomeAccepted),
			expected: attribute.NewSet(
				attribute.String(componentIDAttribute, instance),
				attribute.String(outcomeAttribute, string(outcomeAccepted)),
			),
		},
		{
			name:   "a review kind that has an option is unaffected",
			option: options.forReview(tokenReviewKind),
			expected: attribute.NewSet(
				attribute.String(componentIDAttribute, instance),
				attribute.String(reviewAttribute, string(tokenReviewKind)),
			),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			require.NotNil(t, tt.option, "a nil option would panic in Add or Record")
			// The attributes of an option are readable through the
			// configuration of the measurement it would make.
			got := metric.NewAddConfig([]metric.AddOption{tt.option}).Attributes()
			require.Equal(t, tt.expected, got)
		})
	}
}

// TestRequestMetric pins the request counter: one point per outcome, and
// exactly one increment per call of Authenticate.
func TestRequestMetric(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// points are every point the counter must hold afterwards.
		points []metricdata.DataPoint[int64]
		// run drives Authenticate the way the case happens.
		run func(t *testing.T) *componenttest.Telemetry
	}{
		{
			name:   "an accepted request",
			points: []metricdata.DataPoint[int64]{outcomePoint(outcomeAccepted, 1)},
			run: func(t *testing.T) *componenttest.Telemetry {
				a, _, tt := newMeteredAuth(t, baseConfig(),
					newFakeClient(tokenReviewReactor(authenticatedStatus())), nil)

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				require.NoError(t, err)

				return tt
			},
		},
		{
			name:   "a request that passed the access check counts once",
			points: []metricdata.DataPoint[int64]{outcomePoint(outcomeAccepted, 1)},
			run: func(t *testing.T) *componenttest.Telemetry {
				a, _, tt := newMeteredAuth(t, authzConfig(fixedDestination()), authzClient(allowAccess()), nil)

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				require.NoError(t, err)

				return tt
			},
		},
		{
			name:   "a token the API server did not accept",
			points: []metricdata.DataPoint[int64]{outcomePoint(outcomeUnauthenticated, 1)},
			run: func(t *testing.T) *componenttest.Telemetry {
				a, _, tt := newMeteredAuth(t, baseConfig(), newFakeClient(tokenReviewReactor(
					authenticationv1.TokenReviewStatus{Error: "unknown token"})), nil)

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, errUnauthenticated)

				return tt
			},
		},
		{
			name:   "a denied access check counts once",
			points: []metricdata.DataPoint[int64]{outcomePoint(outcomeDenied, 1)},
			run: func(t *testing.T) *componenttest.Telemetry {
				a, _, tt := newMeteredAuth(t, authzConfig(fixedDestination()),
					authzClient(accessReviewReactor(authorizationv1.SubjectAccessReviewStatus{Denied: true})), nil)

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, errDenied)

				return tt
			},
		},
		{
			name:   "a review that could not be made",
			points: []metricdata.DataPoint[int64]{outcomePoint(outcomeError, 1)},
			run: func(t *testing.T) *componenttest.Telemetry {
				a, _, tt := newMeteredAuth(t, baseConfig(),
					newFakeClient(failingReactor(errors.New("connection refused"))), nil)

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, errUnavailable)

				return tt
			},
		},
		{
			name: "a request over the limit",
			points: []metricdata.DataPoint[int64]{
				outcomePoint(outcomeAccepted, 1),
				outcomePoint(outcomeLimited, 1),
			},
			run: func(t *testing.T) *componenttest.Telemetry {
				// The clock stands still, so the limiter cannot refill however
				// long the machine takes between the two requests.
				a, _, tt := newMeteredAuth(t, withOneReview(baseConfig()),
					newFakeClient(tokenReviewReactor(authenticatedStatus())), newFakeClock())

				_, err := a.Authenticate(requestContext(t), bearerHeader("token-a"))
				require.NoError(t, err, "the burst covers the first review")

				_, err = a.Authenticate(requestContext(t), bearerHeader("token-b"))
				requireSenderError(t, err, errLimited)

				return tt
			},
		},
		{
			name:   "two requests of the same outcome",
			points: []metricdata.DataPoint[int64]{outcomePoint(outcomeUnauthenticated, 2)},
			run: func(t *testing.T) *componenttest.Telemetry {
				a, _, tt := newMeteredAuth(t, baseConfig(), newFakeClient(tokenReviewReactor(
					authenticationv1.TokenReviewStatus{Error: "unknown token"})), nil)

				for range 2 {
					_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
					requireSenderError(t, err, errUnauthenticated)
				}

				return tt
			},
		},
		{
			name:   "a request answered from the cache counts as well",
			points: []metricdata.DataPoint[int64]{outcomePoint(outcomeAccepted, 2)},
			run: func(t *testing.T) *componenttest.Telemetry {
				kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
				a, _, tt := newMeteredAuth(t, baseConfig(), kubeClient, newFakeClock())

				for range 2 {
					_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
					require.NoError(t, err)
				}
				require.Len(t, tokenReviewSpecs(t, kubeClient), 1, "the second request used the cache")

				return tt
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			requireOutcomes(t, tt.run(t), tt.points...)
		})
	}
}

// TestForwardedValueRejectionIsCounted pins the telemetry of the two
// rejections of a value the request metadata does not carry: the request is
// counted once with its outcome, and the review that would have been about a
// value nothing forwards is nowhere in the cache counters or in the call
// durations, because it was never looked up nor made.
func TestForwardedValueRejectionIsCounted(t *testing.T) {
	t.Parallel()

	t.Run("the token", func(t *testing.T) {
		t.Parallel()

		kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
		a, _, tt := newMeteredAuth(t, baseConfig(), kubeClient, newFakeClock())

		_, err := a.Authenticate(
			metadataContext(t, map[string][]string{"authorization": {"Bearer other-token"}}),
			bearerHeader(testToken),
		)
		requireSenderError(t, err, errUnauthenticated)

		requireOutcomes(t, tt, outcomePoint(outcomeUnauthenticated, 1))
		require.Empty(t, kubeClient.Actions())
		for _, name := range []string{cacheHitsMetric, cacheMissesMetric, apiCallDurationMetric} {
			requireNoMetric(t, tt, name)
		}
	})

	t.Run("the destination", func(t *testing.T) {
		t.Parallel()

		kubeClient := authzClient(allowAccess())
		a, _, tt := newMeteredAuth(t, headerDestination(), kubeClient, newFakeClock())

		sources := bearerHeader(testToken)
		sources["x-tenant"] = []string{"team-beta"}

		_, err := a.Authenticate(
			metadataContext(t, map[string][]string{
				"authorization": {"Bearer " + testToken},
				"x-tenant":      {"team-gamma"},
			}),
			sources,
		)
		requireSenderError(t, err, errDestinationRepeated)

		requireOutcomes(t, tt, outcomePoint(outcomeDenied, 1))
		require.Empty(t, accessReviewSpecs(t, kubeClient))

		// The token was reviewed, which is one lookup and one call of that kind
		// alone: the access review is counted nowhere.
		metadatatest.AssertEqualExtensionK8sAuthCacheMisses(t, tt,
			[]metricdata.DataPoint[int64]{reviewPoint(tokenReviewKind, 1)},
			metricdatatest.IgnoreTimestamp())
		requireNoMetric(t, tt, cacheHitsMetric)
		requireDurations(t, tt, map[reviewKind]time.Duration{tokenReviewKind: 0})
	})
}

// TestQueryOnlyValueRejectionIsCounted is TestForwardedValueRejectionIsCounted
// for the other half of the rule: a value the request metadata carries nothing
// of, because it arrived in the URL query alone. The request is counted once
// with its outcome, and the review it would have cost is never made.
func TestQueryOnlyValueRejectionIsCounted(t *testing.T) {
	t.Parallel()

	t.Run("the token", func(t *testing.T) {
		t.Parallel()

		kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
		a, _, tt := newMeteredAuth(t, baseConfig(), kubeClient, newFakeClock())

		// The metadata is populated and carries no authorization header, so
		// the token the extension read came from the query.
		_, err := a.Authenticate(
			metadataContext(t, map[string][]string{"host": {"gateway"}}),
			bearerHeader(testToken),
		)
		requireSenderError(t, err, errUnauthenticated)

		requireOutcomes(t, tt, outcomePoint(outcomeUnauthenticated, 1))
		require.Empty(t, kubeClient.Actions(), "the token costs no API call")
		for _, name := range []string{cacheHitsMetric, cacheMissesMetric, apiCallDurationMetric} {
			requireNoMetric(t, tt, name)
		}
	})

	t.Run("the destination", func(t *testing.T) {
		t.Parallel()

		kubeClient := authzClient(allowAccess())
		a, _, tt := newMeteredAuth(t, headerDestination(), kubeClient, newFakeClock())

		sources := bearerHeader(testToken)
		sources["x-tenant"] = []string{"team-beta"}

		_, err := a.Authenticate(
			metadataContext(t, map[string][]string{"authorization": {"Bearer " + testToken}}),
			sources,
		)
		requireSenderError(t, err, errDestinationRepeated)

		requireOutcomes(t, tt, outcomePoint(outcomeDenied, 1))
		require.Empty(t, accessReviewSpecs(t, kubeClient),
			"the destination costs no SubjectAccessReview")

		// The token agreed with the metadata and was reviewed, which is the
		// one lookup and the one call of this request.
		metadatatest.AssertEqualExtensionK8sAuthCacheMisses(t, tt,
			[]metricdata.DataPoint[int64]{reviewPoint(tokenReviewKind, 1)},
			metricdatatest.IgnoreTimestamp())
		requireNoMetric(t, tt, cacheHitsMetric)
		requireDurations(t, tt, map[reviewKind]time.Duration{tokenReviewKind: 0})
	})
}

// TestCacheMetrics pins the cache counters: one point per lookup, per kind of
// review.
func TestCacheMetrics(t *testing.T) {
	t.Parallel()

	t.Run("the first request misses and the second hits", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		a, _, tt := newMeteredAuth(t, baseConfig(),
			newFakeClient(tokenReviewReactor(authenticatedStatus())), clock)

		_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		require.NoError(t, err)
		metadatatest.AssertEqualExtensionK8sAuthCacheMisses(t, tt,
			[]metricdata.DataPoint[int64]{reviewPoint(tokenReviewKind, 1)}, metricdatatest.IgnoreTimestamp())
		requireNoMetric(t, tt, cacheHitsMetric)

		_, err = a.Authenticate(requestContext(t), bearerHeader(testToken))
		require.NoError(t, err)
		metadatatest.AssertEqualExtensionK8sAuthCacheHits(t, tt,
			[]metricdata.DataPoint[int64]{reviewPoint(tokenReviewKind, 1)}, metricdatatest.IgnoreTimestamp())
		metadatatest.AssertEqualExtensionK8sAuthCacheMisses(t, tt,
			[]metricdata.DataPoint[int64]{reviewPoint(tokenReviewKind, 1)}, metricdatatest.IgnoreTimestamp())
	})

	t.Run("the access check is counted on its own", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		a, _, tt := newMeteredAuth(t, authzConfig(fixedDestination()), authzClient(allowAccess()), clock)

		_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		require.NoError(t, err)
		metadatatest.AssertEqualExtensionK8sAuthCacheMisses(t, tt, []metricdata.DataPoint[int64]{
			reviewPoint(tokenReviewKind, 1),
			reviewPoint(accessReviewKind, 1),
		}, metricdatatest.IgnoreTimestamp())
		requireNoMetric(t, tt, cacheHitsMetric)

		_, err = a.Authenticate(requestContext(t), bearerHeader(testToken))
		require.NoError(t, err)
		metadatatest.AssertEqualExtensionK8sAuthCacheHits(t, tt, []metricdata.DataPoint[int64]{
			reviewPoint(tokenReviewKind, 1),
			reviewPoint(accessReviewKind, 1),
		}, metricdatatest.IgnoreTimestamp())
		metadatatest.AssertEqualExtensionK8sAuthCacheMisses(t, tt, []metricdata.DataPoint[int64]{
			reviewPoint(tokenReviewKind, 1),
			reviewPoint(accessReviewKind, 1),
		}, metricdatatest.IgnoreTimestamp())
	})

	// Requests that ask the same question while a review runs share it. Each of
	// them looked into the cache and found nothing, so each is a miss, while the
	// look inside the shared review belongs to the lookup that started it and is
	// not counted again.
	t.Run("callers that share one review each count a miss", func(t *testing.T) {
		t.Parallel()

		const callers = 20

		tt := newTestTelemetry(t)
		synctest.Test(t, func(t *testing.T) {
			gate := newReviewGate()
			kubeClient := newFakeClient(tokenReviewReactor(authenticatedStatus()))
			core, logs := observer.New(zap.DebugLevel)
			a := newMeteredExtension(t, baseConfig(), zap.New(core), tt)
			startTestAuth(t, a, gateReviews(kubeClient, gate, nil), nil, logs)

			errs := make([]error, callers)
			done := make(chan struct{}, callers)
			for i := range errs {
				go func() {
					_, errs[i] = a.Authenticate(requestContext(t), bearerHeader(testToken))
					done <- struct{}{}
				}()
			}

			synctest.Wait()
			require.Len(t, gate.started(), 1, "one review serves every caller")

			gate.open()
			for range errs {
				<-done
			}
			for _, err := range errs {
				require.NoError(t, err)
			}
			require.Len(t, tokenReviewSpecs(t, kubeClient), 1)
			require.Empty(t, logs.All())
		})

		metadatatest.AssertEqualExtensionK8sAuthCacheMisses(t, tt,
			[]metricdata.DataPoint[int64]{reviewPoint(tokenReviewKind, callers)},
			metricdatatest.IgnoreTimestamp())
		requireNoMetric(t, tt, cacheHitsMetric)
		require.Len(t, durationPoints(t, tt), 1, "one shared review is one API call")
		require.Equal(t, uint64(1), durationPoints(t, tt)[0].Count)
	})
}

// TestAPICallDuration pins the histogram of the API calls: one point per call
// that was really started, with the time the call took.
func TestAPICallDuration(t *testing.T) {
	t.Parallel()

	t.Run("one point per review of a request", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		kubeClient := withAccessReviews(
			newFakeClient(advancingReactor(clock, 2*time.Second, tokenReviewReactor(authenticatedStatus()))),
			advancingReactor(clock, 3*time.Second, allowAccess()),
		)
		a, _, tt := newMeteredAuth(t, authzConfig(fixedDestination()), kubeClient, clock)

		_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		require.NoError(t, err)
		requireDurations(t, tt, map[reviewKind]time.Duration{
			tokenReviewKind:  2 * time.Second,
			accessReviewKind: 3 * time.Second,
		})

		// The shape of the metric is the one the metadata declares.
		metadatatest.AssertEqualExtensionK8sAuthAPICallDuration(t, tt, []metricdata.HistogramDataPoint[float64]{
			durationPoint(tokenReviewKind),
			durationPoint(accessReviewKind),
		}, metricdatatest.IgnoreValue(), metricdatatest.IgnoreTimestamp())

		// The second request is answered from the cache, so it costs no call.
		_, err = a.Authenticate(requestContext(t), bearerHeader(testToken))
		require.NoError(t, err)
		requireDurations(t, tt, map[reviewKind]time.Duration{
			tokenReviewKind:  2 * time.Second,
			accessReviewKind: 3 * time.Second,
		})
	})

	t.Run("a review the limiter refused is no call", func(t *testing.T) {
		t.Parallel()

		// The token review moves the clock by less than the limiter needs to
		// refill, so the access review of the same request is over the limit.
		clock := newFakeClock()
		kubeClient := withAccessReviews(
			newFakeClient(advancingReactor(clock, 100*time.Millisecond, tokenReviewReactor(authenticatedStatus()))),
			allowAccess(),
		)
		a, _, tt := newMeteredAuth(t, withOneReview(authzConfig(fixedDestination())), kubeClient, clock)

		_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
		requireSenderError(t, err, errLimited, "the token review used the only review there was")

		require.Empty(t, accessReviewSpecs(t, kubeClient))
		requireDurations(t, tt, map[reviewKind]time.Duration{tokenReviewKind: 100 * time.Millisecond})
	})

	t.Run("a call that gave no answer is timed as well", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name    string
			reactor k8stesting.ReactionFunc
		}{
			{name: "the call failed", reactor: failingReactor(errors.New("connection refused"))},
			{name: "the review panicked", reactor: panicReactor("a bug in the review")},
			{
				name: "the API server could not check the token",
				reactor: tokenReviewReactor(authenticationv1.TokenReviewStatus{
					Authenticated: true,
					User:          authorizedUser,
					Error:         "the token could not be checked",
				}),
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				clock := newFakeClock()
				a, _, telemetry := newMeteredAuth(t, baseConfig(),
					newFakeClient(advancingReactor(clock, 4*time.Second, tt.reactor)), clock)

				_, err := a.Authenticate(requestContext(t), bearerHeader(testToken))
				requireSenderError(t, err, errUnavailable)

				requireDurations(t, telemetry, map[reviewKind]time.Duration{tokenReviewKind: 4 * time.Second})
			})
		}
	})

	t.Run("a request without a token asks nothing and times nothing", func(t *testing.T) {
		t.Parallel()

		a, _, tt := newMeteredAuth(t, baseConfig(),
			newFakeClient(tokenReviewReactor(authenticatedStatus())), nil)

		_, err := a.Authenticate(requestContext(t), map[string][]string{})
		requireSenderError(t, err, errUnauthenticated)

		requireNoMetric(t, tt, apiCallDurationMetric)
		requireNoMetric(t, tt, cacheMissesMetric)
	})
}

// leakToken is the token of TestNoCredentialLeak. It is distinctive, so that
// finding it anywhere can only mean that it came from the request.
const leakToken = "sk-leak-canary-9f3a7c21"

// entryTexts returns every text of a log entry: its message, its stack and the
// key and the value of every field. A value is printed, so that a map or a list
// inside a field is read as well.
func entryTexts(entry observer.LoggedEntry) []string {
	texts := []string{entry.Message, entry.LoggerName, entry.Stack}
	for key, value := range entry.ContextMap() {
		texts = append(texts, key, fmt.Sprintf("%v", value))
	}

	return texts
}

// metricTexts returns every text of the metrics the extension recorded: the
// scope, the name, the description and the unit of each one, and the key and
// the value of every attribute of every point.
func metricTexts(t *testing.T, tt *componenttest.Telemetry) []string {
	t.Helper()

	var collected metricdata.ResourceMetrics
	require.NoError(t, tt.Reader.Collect(context.Background(), &collected))

	texts := []string{}
	for _, scope := range collected.ScopeMetrics {
		texts = append(texts, scope.Scope.Name)
		for _, recorded := range scope.Metrics {
			texts = append(texts, recorded.Name, recorded.Description, recorded.Unit)
			switch data := recorded.Data.(type) {
			case metricdata.Sum[int64]:
				for _, point := range data.DataPoints {
					texts = append(texts, attributeTexts(point.Attributes)...)
				}
			case metricdata.Histogram[float64]:
				for _, point := range data.DataPoints {
					texts = append(texts, attributeTexts(point.Attributes)...)
				}
			default:
				require.Failf(t, "unexpected aggregation", "%s is a %T", recorded.Name, recorded.Data)
			}
		}
	}

	return texts
}

// attributeTexts returns the key and the value of every attribute of a point.
func attributeTexts(set attribute.Set) []string {
	texts := []string{}
	for _, pair := range set.ToSlice() {
		texts = append(texts, string(pair.Key), pair.Value.Emit())
	}

	return texts
}

// totalRequests is how many requests the extension counted, over every outcome.
func totalRequests(t *testing.T, tt *componenttest.Telemetry) int64 {
	t.Helper()

	got, err := tt.GetMetric(requestsMetric)
	require.NoError(t, err)
	sum, ok := got.Data.(metricdata.Sum[int64])
	require.True(t, ok, "unexpected aggregation %T", got.Data)

	var total int64
	for _, point := range sum.DataPoints {
		total += point.Value
	}

	return total
}

// leakCheck is what every case of TestNoCredentialLeak looks at once the
// request is through.
type leakCheck struct {
	logs      *observer.ObservedLogs
	telemetry *componenttest.Telemetry
	// started reports whether the extension was started, and so whether its
	// start-up line is among the log entries.
	started bool
	// expected is the error the sender should have got, nil for an accepted
	// request; err is the one it got.
	expected error
	err      error
	// redacted are the fields of the log line that must carry the redaction
	// marker. They are the positive control of a case: without them a hostile
	// answer that never arrived would pass for the wrong reason.
	redacted []string
	// user is the authenticated user the log line must name, when the extension
	// knows one.
	user string
	// panicked says that the review of the case panicked, which logs the stack
	// of it at Error besides the rejection of the request.
	panicked bool
}

func (c leakCheck) require(t *testing.T) {
	t.Helper()

	if c.expected == nil {
		require.NoError(t, c.err)
	} else {
		requireSenderError(t, c.err, c.expected)
		require.NotContains(t, c.err.Error(), leakToken, "the error text carries the token")
		st, ok := status.FromError(c.err)
		require.True(t, ok, "the error is a gRPC status")
		require.NotContains(t, st.Message(), leakToken, "the gRPC status carries the token")
	}

	entries := c.logs.All()
	if c.started {
		require.NotEmpty(t, entries)
		require.Equal(t, startedMessage, entries[0].Message, "the start-up line is read as well")
	}
	aboveWarn := 0
	for _, entry := range entries {
		if entry.Level >= zap.WarnLevel {
			aboveWarn++
		}
		for _, text := range entryTexts(entry) {
			require.NotContains(t, text, leakToken, "a log line carries the token: %v", entry)
		}
	}
	if c.expected == nil {
		require.Zero(t, aboveWarn, "an accepted request is not logged at warn or above")
	} else {
		// One rejection line per request, and the stack of a review that
		// panicked, which is the one line the extension logs above Warn.
		expected := 1
		if c.panicked {
			expected = 2
		}
		require.Equal(t, expected, aboveWarn, "one line is logged per rejected request")
		fields := entries[len(entries)-1].ContextMap()
		for _, key := range c.redacted {
			require.Contains(t, fields[key], redacted, "field %q is logged with the token removed", key)
		}
		if c.user != "" {
			require.Equal(t, c.user, fields["user"], "the line names the authenticated user")
		}
	}

	for _, text := range metricTexts(t, c.telemetry) {
		require.NotContains(t, text, leakToken, "a metric carries the token")
	}
	require.Equal(t, int64(1), totalRequests(t, c.telemetry), "the request is counted once")
}

// TestNoCredentialLeak is the proof that the observability of the extension
// costs no credential. The API server of every case is hostile: it echoes the
// token back in what it says about the token review, about the access review
// and in the error of the call, and the sender puts its own token in the
// destination header, which a sender is free to do. After each case the token
// is looked for in every log line, in every metric and in the error the sender
// got.
//
// It covers every case of TestSenderErrors, so that a sender case that is added
// there is added here as well; the two timing cases are below the table,
// because they need the clock of a synctest bubble.
func TestNoCredentialLeak(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  *Config
		// noToken leaves the bearer header out of the request. A case that
		// sends a header of its own puts it in sources.
		noToken bool
		// noStart leaves the extension unstarted, which is the case of a
		// request that arrives too early or after a shutdown.
		noStart bool
		// sources are the headers of the request besides the bearer token.
		sources map[string][]string
		// metadata are the client details of a receiver with
		// include_metadata. A case that does not set it runs with the client
		// details of a receiver that forwards nothing of the request.
		metadata map[string][]string
		// tokens answers the token reviews; an authenticated token when it is
		// not set. access answers the access reviews.
		tokens k8stesting.ReactionFunc
		access k8stesting.ReactionFunc
		// expected is the error the sender gets, nil for an accepted request.
		expected error
		// redacted are the fields of the log line that must carry the redaction
		// marker. They are the positive control of the case: without them a
		// hostile answer that never arrived would pass for the wrong reason.
		redacted []string
		// user is the authenticated user the log line must name.
		user string
		// panicked says that the review of the case panicked.
		panicked bool
	}{
		{
			name:     "no bearer token",
			cfg:      baseConfig(),
			noToken:  true,
			expected: errUnauthenticated,
		},
		{
			// The value of the header is the sender's own, so it is hostile
			// whatever the API server answers.
			name:     "a malformed authorization header",
			cfg:      baseConfig(),
			noToken:  true,
			sources:  map[string][]string{"authorization": {"Basic " + leakToken}},
			expected: errUnauthenticated,
		},
		{
			name:     "an authorization header with two tokens",
			cfg:      baseConfig(),
			noToken:  true,
			sources:  map[string][]string{"authorization": {"Bearer " + leakToken + " " + leakToken}},
			expected: errUnauthenticated,
		},
		{
			name: "the token belongs to another audience",
			cfg:  audienceConfig("otel-gateway"),
			tokens: tokenReviewReactor(authenticationv1.TokenReviewStatus{
				Authenticated: true,
				User:          authorizedUser,
				Audiences:     []string{"other"},
			}),
			expected: errUnauthenticated,
			user:     authorizedUser.Username,
		},
		{
			name: "the API server did not accept the token",
			cfg:  baseConfig(),
			tokens: tokenReviewReactor(authenticationv1.TokenReviewStatus{
				Error: "unknown token " + leakToken,
			}),
			expected: errUnauthenticated,
			redacted: []string{"error"},
		},
		{
			name:     "the token review call fails",
			cfg:      baseConfig(),
			tokens:   failingReactor(errors.New("post of " + leakToken + " failed")),
			expected: errUnavailable,
			redacted: []string{"error"},
		},
		{
			name: "the token review reports an error",
			cfg:  baseConfig(),
			tokens: tokenReviewReactor(authenticationv1.TokenReviewStatus{
				Authenticated: true,
				User:          authorizedUser,
				Error:         "the token " + leakToken + " could not be checked",
			}),
			expected: errUnavailable,
			redacted: []string{"error"},
		},
		{
			// The API server names what it refused, which can echo the token
			// back. The cause of such a failure stays reachable for the reason
			// of the log line, but only its redacted text is logged.
			name:     "the token review is forbidden",
			cfg:      baseConfig(),
			tokens:   forbiddenReactor(tokenReviewResource, "the token "+leakToken+" was rejected"),
			expected: errUnavailable,
			redacted: []string{"error"},
		},
		{
			name:     "the access review is forbidden",
			cfg:      headerDestination(),
			sources:  map[string][]string{"x-tenant": {leakToken}},
			access:   forbiddenReactor(accessReviewResource, "the token "+leakToken+" was rejected"),
			expected: errUnavailable,
			redacted: []string{"error", "namespace"},
		},
		{
			name:     "the review panics",
			cfg:      baseConfig(),
			tokens:   panicReactor(errors.New("a bug in the review of " + leakToken)),
			expected: errUnavailable,
			redacted: []string{"error"},
			panicked: true,
		},
		{
			name:    "the access check denies the request and quotes the token",
			cfg:     headerDestination(),
			sources: map[string][]string{"x-tenant": {leakToken}},
			access: accessReviewReactor(authorizationv1.SubjectAccessReviewStatus{
				Denied:          true,
				Reason:          "no access to " + leakToken,
				EvaluationError: "the webhook refused " + leakToken,
			}),
			expected: errDenied,
			redacted: []string{"error", "namespace"},
		},
		{
			name:     "the access review call fails",
			cfg:      headerDestination(),
			sources:  map[string][]string{"x-tenant": {leakToken}},
			access:   failingReactor(errors.New("post of " + leakToken + " failed")),
			expected: errUnavailable,
			redacted: []string{"error", "namespace"},
		},
		{
			name:     "the destination header is missing",
			cfg:      headerDestination(),
			access:   allowAccess(),
			expected: errDestinationMissing,
		},
		{
			name:     "the destination header is repeated",
			cfg:      headerDestination(),
			sources:  map[string][]string{"x-tenant": {leakToken, leakToken}},
			access:   allowAccess(),
			expected: errDestinationRepeated,
		},
		{
			// The value carries the token and a control character, so it is
			// refused before any review: nothing of it may reach a log line.
			name:     "the destination header is not valid",
			cfg:      headerDestination(),
			sources:  map[string][]string{"x-tenant": {leakToken + "\n" + leakToken}},
			access:   allowAccess(),
			expected: errDestinationInvalid,
		},
		{
			// The token arrived in the URL query alone: the client details the
			// receiver cloned from the headers carry none of it, so nothing
			// forwards it and no review is spent on it.
			name:     "the token is in no header of the request metadata",
			cfg:      baseConfig(),
			metadata: map[string][]string{"host": {"gateway"}},
			expected: errUnauthenticated,
		},
		{
			// The destination arrived in the URL query alone. The token agrees
			// with the metadata, so it is reviewed; the destination is not.
			name:    "the destination is in no header of the request metadata",
			cfg:     headerDestination(),
			sources: map[string][]string{"x-tenant": {leakToken}},
			access:  allowAccess(),
			metadata: map[string][]string{
				"host":          {"gateway"},
				"authorization": {"Bearer " + leakToken},
			},
			expected: errDestinationRepeated,
		},
		{
			name:     "the access review is over the limit",
			cfg:      withOneReview(headerDestination()),
			sources:  map[string][]string{"x-tenant": {leakToken}},
			access:   allowAccess(),
			expected: errLimited,
			redacted: []string{"namespace"},
		},
		{
			name:     "the extension is not running",
			cfg:      baseConfig(),
			noStart:  true,
			expected: errUnavailable,
		},
		{
			name:    "an accepted request",
			cfg:     headerDestination(),
			sources: map[string][]string{"x-tenant": {leakToken}},
			access:  allowAccess(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tokens := tt.tokens
			if tokens == nil {
				tokens = tokenReviewReactor(authenticatedStatus())
			}
			kubeClient := newFakeClient(tokens)
			if tt.access != nil {
				withAccessReviews(kubeClient, tt.access)
			}

			telemetry := newTestTelemetry(t)
			core, logs := observer.New(zap.DebugLevel)
			a := newMeteredExtension(t, tt.cfg, zap.New(core), telemetry)
			if !tt.noStart {
				// The clock stands still: no case of this table waits for
				// anything, and the limiter of the limited case must not refill.
				a.now = newFakeClock().Now
				startTestAuthKeepingLogs(t, a, kubeClient)
			}

			sources := map[string][]string{}
			if !tt.noToken {
				sources = bearerHeader(leakToken)
			}
			for key, values := range tt.sources {
				sources[key] = values
			}

			ctx := requestContext(t)
			if tt.metadata != nil {
				ctx = metadataContext(t, tt.metadata)
			}

			_, err := a.Authenticate(ctx, sources)

			leakCheck{
				logs:      logs,
				telemetry: telemetry,
				started:   !tt.noStart,
				expected:  tt.expected,
				err:       err,
				redacted:  tt.redacted,
				user:      tt.user,
				panicked:  tt.panicked,
			}.require(t)
		})
	}

	// A review that does not answer ends with its own timeout, and a caller
	// that gives up leaves the review running. Both need the clock of a
	// synctest bubble, so they are not in the table above.
	t.Run("the token review call times out", func(t *testing.T) {
		t.Parallel()

		telemetry := newTestTelemetry(t)
		core, logs := observer.New(zap.DebugLevel)
		var senderErr error

		synctest.Test(t, func(t *testing.T) {
			// The gate is never opened, so the call ends with the review
			// timeout. Its reactor is hostile, but it never answers: the only
			// text of this rejection is the one the timeout made, so there is
			// no redaction marker to assert here.
			gate := newReviewGate()
			kubeClient := newFakeClient(failingReactor(errors.New("post of " + leakToken + " failed")))
			a := newMeteredExtension(t, baseConfig(), zap.New(core), telemetry)
			startTestAuthKeepingLogs(t, a, gateReviews(kubeClient, gate, nil))

			_, senderErr = a.Authenticate(requestContext(t), bearerHeader(leakToken))
		})

		leakCheck{
			logs:      logs,
			telemetry: telemetry,
			started:   true,
			expected:  errUnavailable,
			err:       senderErr,
		}.require(t)

		// The clock of the bubble moves only while every goroutine waits, so
		// the call took exactly the review timeout.
		requireDurations(t, telemetry, map[reviewKind]time.Duration{tokenReviewKind: defaultReviewTimeout})
	})

	t.Run("the caller gives up while a review runs", func(t *testing.T) {
		t.Parallel()

		telemetry := newTestTelemetry(t)
		core, logs := observer.New(zap.DebugLevel)
		var senderErr error

		synctest.Test(t, func(t *testing.T) {
			gate := newReviewGate()
			kubeClient := newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
				Error: "unknown token " + leakToken,
			}))
			a := newMeteredExtension(t, baseConfig(), zap.New(core), telemetry)
			startTestAuthKeepingLogs(t, a, gateReviews(kubeClient, gate, nil))

			ctx, cancel := context.WithCancel(requestContext(t))
			defer cancel()

			results := make(chan error, 1)
			go func() {
				_, err := a.Authenticate(ctx, bearerHeader(leakToken))
				results <- err
			}()

			synctest.Wait()
			require.Len(t, gate.started(), 1, "the review is running")

			cancel()
			senderErr = <-results

			// The review keeps running for the callers that still wait, so it
			// is let through before the bubble ends.
			gate.open()
			synctest.Wait()
		})

		leakCheck{
			logs:      logs,
			telemetry: telemetry,
			started:   true,
			expected:  errUnavailable,
			err:       senderErr,
		}.require(t)
	})

	// The texts of the reviewer reach the caller, which logs them. They are
	// redacted where they are made, so that a later caller cannot forget it.
	t.Run("the reviewer removes the token from the texts it returns", func(t *testing.T) {
		t.Parallel()

		t.Run("the call failed", func(t *testing.T) {
			t.Parallel()

			r := &reviewer{client: newFakeClient(failingReactor(errors.New("post of " + leakToken + " failed")))}

			_, err := r.reviewToken(t.Context(), leakToken)
			require.ErrorContains(t, err, redacted)
			require.NotContains(t, err.Error(), leakToken)
		})

		t.Run("an error next to an authenticated token", func(t *testing.T) {
			t.Parallel()

			r := &reviewer{client: newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
				Authenticated: true,
				User:          authorizedUser,
				Error:         "the token " + leakToken + " could not be checked",
			}))}

			_, err := r.reviewToken(t.Context(), leakToken)
			require.ErrorContains(t, err, redacted)
			require.NotContains(t, err.Error(), leakToken)
		})

		t.Run("a token the API server did not accept", func(t *testing.T) {
			t.Parallel()

			r := &reviewer{client: newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
				Error: "unknown token " + leakToken,
			}))}

			result, err := r.reviewToken(t.Context(), leakToken)
			require.NoError(t, err)
			require.Contains(t, result.detail, redacted)
			require.NotContains(t, result.detail, leakToken)
		})
	})
}
