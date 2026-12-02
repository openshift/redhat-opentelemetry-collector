// SPDX-License-Identifier: Apache-2.0

package k8sauthextension // import "github.com/openshift/redhat-opentelemetry-collector/extension/k8sauthextension"

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/collector/client"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
	"go.opentelemetry.io/collector/extension/extensionauth"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.uber.org/zap"
	"golang.org/x/sync/singleflight"
	"golang.org/x/time/rate"
	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/kubernetes"

	"github.com/openshift/redhat-opentelemetry-collector/extension/k8sauthextension/internal/metadata"
)

var (
	_ extension.Extension  = (*k8sAuth)(nil)
	_ extensionauth.Server = (*k8sAuth)(nil)
)

// redacted replaces a token in a text that is logged.
const redacted = "[REDACTED]"

const (
	// maxLoggedValue is the longest destination value a log line carries: the
	// longest name Kubernetes accepts. The sender chooses the value, so a
	// longer one is cut.
	maxLoggedValue = 253
	// truncatedMarker ends a destination value that was cut.
	truncatedMarker = "...[truncated]"
)

// The messages the extension logs. The outcome is part of the message of a
// rejection, not only of its fields: the log sampler of the collector keys on
// the level and the message, so a flood of one outcome would otherwise hide the
// rare ones behind it.
const (
	startedMessage        = "k8s_auth started"
	rejectedMessagePrefix = "Request rejected: "
	// panickedMessage names a bug in a review. It is the one line the
	// extension logs above Warn: a panic is no answer about a sender, and
	// without its stack nothing of it would be left to find the bug with.
	panickedMessage = "k8s_auth review panicked"
)

// The modes the start-up line names. An operator reads it to see whether the
// access check is on: the API server of an operator-managed collector drops an
// authorization key that has no value before the collector sees it, so a
// configuration that was meant to authorize can arrive as authentication alone.
const (
	modeAuthentication = "authentication"
	modeAccessCheck    = "authentication and access check"
)

// The attributes of the internal telemetry. Their values are the component ID
// of the extension instance and the fixed outcomes and review kinds below; a
// token, a user name, a destination value and anything else that comes from a
// request or from the API server never becomes an attribute.
const (
	// componentIDAttribute names the instance of the extension a point came
	// from, so that the points of two instances of one collector are two
	// series. Its name is the one the collector itself identifies a component
	// with on its internal telemetry (internal/telemetry/attribute.go of
	// opentelemetry-collector), and its value is the component ID of the
	// instance, which comes from the configuration and never from a request.
	componentIDAttribute = "otelcol.component.id"
	outcomeAttribute     = "outcome"
	reviewAttribute      = "review"
)

// outcome is what the extension did with a request. It names the rejection in
// the log line and carries the outcome attribute of the request metric.
type outcome string

const (
	// outcomeAccepted means the request carried a token the API server accepted
	// and, where the access check is on, an access the user is allowed.
	outcomeAccepted outcome = "accepted"
	// outcomeUnauthenticated means the token was missing or the API server did
	// not accept it.
	outcomeUnauthenticated outcome = "unauthenticated"
	// outcomeDenied means Kubernetes RBAC did not allow the user to write to the
	// destination of the request, or the request did not name the destination as
	// the configuration asks.
	outcomeDenied outcome = "denied"
	// outcomeError means the token or the access could not be checked.
	outcomeError outcome = "error"
	// outcomeLimited means the extension did not check the request, because the
	// limit of reviews is reached.
	outcomeLimited outcome = "limited"
)

// allOutcomes and allReviewKinds are every value the two attributes can have.
// They are the values the enum of each attribute declares in the metadata.yaml
// of the extension, and an instance builds one measurement option per value of
// each.
var (
	allOutcomes = []outcome{
		outcomeAccepted, outcomeUnauthenticated, outcomeDenied, outcomeError, outcomeLimited,
	}
	allReviewKinds = []reviewKind{tokenReviewKind, accessReviewKind}
)

// measurementOptions are the attributes of every measurement one instance of
// the extension makes: the component ID of the instance, and the outcome of a
// request or the kind of a review.
//
// They are built once, when the extension is built: the instance never
// changes, so a request costs no attribute set of its own.
type measurementOptions struct {
	// instance names the extension instance. Every option below carries it.
	instance attribute.KeyValue
	outcomes map[outcome]metric.MeasurementOption
	reviews  map[reviewKind]metric.MeasurementOption
}

// newMeasurementOptions builds the options of the instance with the component
// ID id.
func newMeasurementOptions(id component.ID) measurementOptions {
	instance := attribute.String(componentIDAttribute, id.String())

	options := measurementOptions{
		instance: instance,
		outcomes: make(map[outcome]metric.MeasurementOption, len(allOutcomes)),
		reviews:  make(map[reviewKind]metric.MeasurementOption, len(allReviewKinds)),
	}
	for _, o := range allOutcomes {
		options.outcomes[o] = metric.WithAttributes(instance, attribute.String(outcomeAttribute, string(o)))
	}
	for _, kind := range allReviewKinds {
		options.reviews[kind] = metric.WithAttributes(instance, attribute.String(reviewAttribute, string(kind)))
	}

	return options
}

// forOutcome names the instance and the outcome of a request in a measurement.
//
// An outcome that was added without an option of its own still names both; it
// is built here rather than looked up, which costs an attribute set, and
// TestMeasurementOptionsCoverEveryValue is there so that it does not happen.
// It is built rather than missing on purpose: a nil measurement option would
// panic while a request is served.
func (m measurementOptions) forOutcome(o outcome) metric.MeasurementOption {
	if option, ok := m.outcomes[o]; ok {
		return option
	}

	return metric.WithAttributes(m.instance, attribute.String(outcomeAttribute, string(o)))
}

// forReview names the instance and the kind of a review in a measurement. A
// kind without an option of its own is handled as in forOutcome.
func (m measurementOptions) forReview(kind reviewKind) metric.MeasurementOption {
	if option, ok := m.reviews[kind]; ok {
		return option
	}

	return metric.WithAttributes(m.instance, attribute.String(reviewAttribute, string(kind)))
}

// state is everything Start builds and a request uses. It is put in place and
// taken away as a whole, so that a request never sees half of a Start or half
// of a Shutdown.
type state struct {
	reviewer *reviewer
	cache    *resultCache
	limiter  *rate.Limiter
	// flights holds the reviews that are running, so that requests which ask
	// the same question share one API call.
	flights singleflight.Group
	// ctx ends when the extension shuts down. Every review runs with it, not
	// with the context of a request, so that a review outlives the request that
	// started it but never the extension.
	ctx    context.Context
	cancel context.CancelFunc
	// now is the clock of the cache and of the limiter.
	now func() time.Time
}

// k8sAuth is a server authenticator that verifies the bearer token of a request
// with the Kubernetes TokenReview API and exposes the authenticated identity to
// the pipeline.
type k8sAuth struct {
	cfg    *Config
	logger *zap.Logger
	// telemetry holds the instruments of the internal metrics.
	telemetry *metadata.TelemetryBuilder
	// measurements are the attributes every measurement of this instance
	// carries.
	measurements measurementOptions

	// newClient builds the Kubernetes client. The tests replace it.
	newClient func(*Config) (kubernetes.Interface, error)
	// now is the clock the cache and the limiter use. The tests replace it.
	now func() time.Time
	// state is put in place by Start and taken away by Shutdown. A request that
	// arrives before the one or after the other finds nothing and is rejected.
	// It is read by every request, from its own goroutine, while Start and
	// Shutdown write it, so it is held behind an atomic pointer.
	state atomic.Pointer[state]
}

func newExtension(cfg *Config, set extension.Settings) (*k8sAuth, error) {
	telemetry, err := metadata.NewTelemetryBuilder(set.TelemetrySettings)
	if err != nil {
		return nil, fmt.Errorf("cannot build the internal telemetry: %w", err)
	}

	return &k8sAuth{
		cfg:          cfg,
		logger:       set.Logger,
		telemetry:    telemetry,
		measurements: newMeasurementOptions(set.ID),
		newClient:    newKubeClient,
		now:          time.Now,
	}, nil
}

func (a *k8sAuth) Start(context.Context, component.Host) error {
	kubeClient, err := a.newClient(a.cfg)
	if err != nil {
		return fmt.Errorf("cannot build the Kubernetes client: %w", err)
	}

	cache, err := newResultCache(a.cfg.Cache, a.now)
	if err != nil {
		return err
	}

	r := &reviewer{client: kubeClient, audiences: a.cfg.Audiences}
	if authorization := a.cfg.Authorization.Get(); authorization != nil {
		r.access = authorizationv1.ResourceAttributes{
			Group:    authorization.ResourceAttributes.Group,
			Resource: authorization.ResourceAttributes.Resource,
			Verb:     authorization.ResourceAttributes.Verb,
		}
	}

	// The context of the extension is not the context of Start, which ends once
	// the collector has started. It ends in Shutdown.
	ctx, cancel := context.WithCancel(context.Background())
	previous := a.state.Swap(&state{
		reviewer: r,
		cache:    cache,
		limiter:  rate.NewLimiter(rate.Limit(a.cfg.Limits.ReviewsPerSecond), a.cfg.Limits.Burst),
		ctx:      ctx,
		cancel:   cancel,
		now:      a.now,
	})
	// The collector starts an extension once. A second Start would leave the
	// reviews of the first one without an end, so the state it replaces is
	// ended here.
	if previous != nil {
		previous.cancel()
	}

	// The extension serves requests from here on, so this is logged last: a
	// Start that failed says so and nothing else.
	a.logger.Info(startedMessage, a.startFields()...)

	return nil
}

// startFields says what the extension will do with the requests it gets: the
// mode it runs in, what the access check asks Kubernetes RBAC about, and the
// cache and the limits. Nothing in the configuration is a secret, so nothing
// here is redacted; a value that is not set is left out rather than logged
// empty.
//
// The fields of the access check carry the access_ prefix so that none of
// them can collide with a field the collector's own logger already carries
// for every component: "resource" in particular is a field a real collector
// adds to the logger of every component (see
// service/telemetry/otelconftelemetry/logger.go of opentelemetry-collector),
// so a plain "resource" field here would make the JSON of the line carry the
// key twice, and a log pipeline that parses it would keep only one of them.
func (a *k8sAuth) startFields() []zap.Field {
	authorization := a.cfg.Authorization.Get()

	mode := modeAuthentication
	if authorization != nil {
		mode = modeAccessCheck
	}
	fields := []zap.Field{zap.String("mode", mode)}

	if authorization != nil {
		attributes := authorization.ResourceAttributes
		// An empty group is the core API group and is left out.
		fields = appendString(fields, "access_group", attributes.Group)
		fields = append(fields,
			zap.String("access_resource", attributes.Resource),
			zap.String("access_verb", attributes.Verb),
		)
		// The namespace and the name of the check are either fixed or taken
		// from one header each, and either of them may be unset.
		fields = appendString(fields, "access_namespace", attributes.Namespace)
		fields = appendString(fields, "access_namespace_from_header", attributes.NamespaceFromHeader)
		fields = appendString(fields, "access_name", attributes.Name)
		fields = appendString(fields, "access_name_from_header", attributes.NameFromHeader)
	}
	if len(a.cfg.Audiences) > 0 {
		fields = append(fields, zap.Strings("audiences", a.cfg.Audiences))
	}

	return append(fields,
		zap.Duration("cache_ttl", a.cfg.Cache.TTL),
		zap.Duration("cache_failure_ttl", a.cfg.Cache.FailureTTL),
		zap.Int("cache_max_entries", a.cfg.Cache.MaxEntries),
		zap.Float64("reviews_per_second", a.cfg.Limits.ReviewsPerSecond),
		zap.Int("burst", a.cfg.Limits.Burst),
		zap.Duration("review_timeout", a.cfg.Limits.ReviewTimeout),
	)
}

// appendString adds a configuration value to a log line, or nothing at all when
// the value is not set.
func appendString(fields []zap.Field, key, value string) []zap.Field {
	if value == "" {
		return fields
	}

	return append(fields, zap.String(key, value))
}

func (a *k8sAuth) Shutdown(context.Context) error {
	// Taking the state away rejects the requests that arrive from now on.
	// Cancelling the context ends every review that is still running, which
	// releases the requests that wait for one. Shutdown without a Start, and a
	// second Shutdown, find nothing and do nothing.
	if st := a.state.Swap(nil); st != nil {
		st.cancel()
	}

	// The builder holds the registration of every callback of an asynchronous
	// instrument. The metrics of today have none, and it is unregistered anyway,
	// so that adding one cannot leave a registration behind.
	a.telemetry.Shutdown()

	return nil
}

// Authenticate verifies the bearer token of a request and, when the token
// belongs to a known user who may write to the destination of the request,
// returns a context that carries that identity.
func (a *k8sAuth) Authenticate(ctx context.Context, sources map[string][]string) (context.Context, error) {
	token, tokenHeader, ok := bearerToken(sources)
	if !ok {
		return ctx, a.reject(ctx, outcomeUnauthenticated, errUnauthenticated, reasonNoBearerToken, "", nil)
	}

	// The token that is reviewed must be the token a pipeline forwards. The
	// check is made before the review, so that a request which is rejected for
	// it costs no API call, and on every request, so that an answer the cache
	// holds cannot carry one.
	md := client.FromContext(ctx).Metadata
	if err := metadataCheck(md, authorizationHeader, tokenHeader); err != nil {
		// Both known causes mean the same to the sender: the token a pipeline
		// would forward is not the token the extension read. They are named
		// apart in the log line alone.
		switch {
		case errors.Is(err, errHeaderNotForwarded):
			return ctx, a.reject(ctx, outcomeUnauthenticated, errUnauthenticated, reasonTokenNotForwarded, "", nil)
		case errors.Is(err, errHeaderNotInMetadata):
			return ctx, a.reject(ctx, outcomeUnauthenticated, errUnauthenticated, reasonTokenNotInMetadata, "", nil)
		default:
			// No known cause, so the rejection claims none: the request is
			// refused as if the token could not be checked, which is what
			// authorize does for a destination header. The text of the failure
			// is logged with the token removed, because a cause that is not
			// known may name the value it was about.
			detail := errors.New(redact(err.Error(), token))

			return ctx, a.reject(ctx, outcomeError, errUnavailable, reasonTokenUnreadable, "", detail)
		}
	}

	// The state is read once: a Shutdown can take it away while this request
	// runs, and the rest of the request uses the one it started with.
	st := a.state.Load()
	if st == nil {
		return ctx, a.reject(ctx, outcomeError, errUnavailable, reasonNotRunning, "", nil)
	}

	value, err := a.lookup(ctx, st, reviewRequest{
		kind: tokenReviewKind,
		key:  tokenKey(token),
		run: func(ctx context.Context) (any, bool, error) {
			result, err := st.reviewer.reviewToken(ctx, token)
			if err != nil {
				return nil, false, err
			}

			// Both answers are definite and are cached: an authenticated token
			// with the lifetime of a positive answer, a token the API server did
			// not accept with the shorter one.
			return result, result.authenticated, nil
		},
	})
	if err != nil {
		return ctx, a.rejectLookup(ctx, err, tokenReviewReasons, "", token)
	}
	result, err := reviewedAs[tokenResult](value)
	if err != nil {
		return ctx, a.reject(ctx, outcomeError, errUnavailable, reasonReviewFailed, "", err)
	}
	if !result.authenticated {
		var detail error
		if result.detail != "" {
			detail = errors.New(result.detail)
		}
		return ctx, a.reject(ctx, outcomeUnauthenticated, errUnauthenticated, result.reason, result.user, detail)
	}

	// The identity is known from here on, so a rejection can name the user. An
	// unauthenticated sender never learns about the destination rule.
	data := &authData{id: result.id}
	if authorization := a.cfg.Authorization.Get(); authorization != nil {
		if err := a.authorize(ctx, st, authorization.ResourceAttributes, sources, md, token, data); err != nil {
			return ctx, err
		}
	}

	info := client.FromContext(ctx)
	info.Auth = data

	// This is the only path that accepts a request, as reject is the only one
	// that rejects it, so every request is counted exactly once.
	a.telemetry.ExtensionK8sAuthRequests.Add(ctx, 1, a.measurements.forOutcome(outcomeAccepted))

	return client.NewContext(ctx, info), nil
}

// authorize asks Kubernetes RBAC whether the authenticated user may write to
// the destination of the request. It returns the error the sender gets, or nil
// and the destination values the sender named on data.
//
// The token is passed in only to keep a token that a sender put in a destination
// header out of the log.
func (a *k8sAuth) authorize(
	ctx context.Context,
	st *state,
	cfg ResourceAttributesConfig,
	sources map[string][]string,
	md client.Metadata,
	token string,
	data *authData,
) error {
	user := data.id.user.Username

	// Both destination headers are read and checked before the first access
	// review, so a request that does not name its destination as the
	// configuration asks costs no API call.
	dest, err := newDestination(cfg, sources, md)
	if err != nil {
		// The log line names the header the configuration asks for and the part
		// of the destination that was read before the problem.
		fields := destinationFields(dest.attributes, token)
		var destErr *destinationError
		if errors.As(err, &destErr) {
			fields = append(fields, zap.String("header", destErr.header))
		}

		switch {
		case errors.Is(err, errHeaderMissing):
			return a.reject(ctx, outcomeDenied, errDestinationMissing, reasonDestinationMissing, user, nil, fields...)
		case errors.Is(err, errHeaderRepeated):
			return a.reject(ctx, outcomeDenied, errDestinationRepeated, reasonDestinationRepeated, user, nil, fields...)
		case errors.Is(err, errHeaderInvalid):
			return a.reject(ctx, outcomeDenied, errDestinationInvalid, reasonDestinationInvalid, user, nil, fields...)
		case errors.Is(err, errHeaderNotForwarded):
			// Which value a pipeline would forward is not certain, which is the
			// case of a repeated header to the sender as well.
			return a.reject(ctx, outcomeDenied, errDestinationRepeated, reasonDestinationNotForwarded, user, nil, fields...)
		case errors.Is(err, errHeaderNotInMetadata):
			// The value arrived in the URL query alone, so a pipeline forwards
			// something else or nothing for it: the same case to the sender.
			return a.reject(ctx, outcomeDenied, errDestinationRepeated, reasonDestinationNotInMetadata, user, nil, fields...)
		default:
			// No known cause, so the rejection claims none: the request is
			// refused as if the check could not be made.
			detail := errors.New(redact(err.Error(), token))
			return a.reject(ctx, outcomeError, errUnavailable, reasonDestinationUnreadable, user, detail, fields...)
		}
	}

	// The identity is taken out of the request data, because the review can
	// outlive the request that started it and must not hold anything of it.
	id := data.id

	fields := destinationFields(dest.attributes, token)
	value, err := a.lookup(ctx, st, reviewRequest{
		kind: accessReviewKind,
		key:  accessKey(token, id, dest.attributes),
		run: func(ctx context.Context) (any, bool, error) {
			result, err := st.reviewer.reviewAccess(ctx, id, dest.attributes)
			if err != nil {
				// The token is known here and not in the reviewer, so the text
				// of the failure is made safe to log here, where the cause of
				// it stays reachable.
				return nil, false, redactedError(err, token)
			}

			// What the API server said about a denial can echo a token the
			// sender put in a destination header, so the token is removed before
			// the text is cached or handed to another request.
			result.reason = redact(result.reason, token)

			return result, result.allowed, nil
		},
	})
	if err != nil {
		return a.rejectLookup(ctx, err, accessReviewReasons, user, token, fields...)
	}
	result, err := reviewedAs[accessResult](value)
	if err != nil {
		return a.reject(ctx, outcomeError, errUnavailable, reasonAccessReviewFailed, user, err, fields...)
	}
	if !result.allowed {
		var detail error
		if result.reason != "" {
			// The review removed the token from this text before it was cached,
			// so it is logged as it is.
			detail = errors.New(result.reason)
		}
		return a.reject(ctx, outcomeDenied, errDenied, reasonAccessDenied, user, detail, fields...)
	}

	data.authorizedNamespace = dest.authorized.namespace
	data.authorizedName = dest.authorized.name

	return nil
}

// reject counts a rejected request, logs one line about it and returns
// senderErr, the fixed error of the case. detail carries what the API server
// said and must already have the token removed; user is the authenticated user,
// when one is known; extra names the destination of the request, when it has
// one. The context carries the client details of the request.
//
// Every rejected request passes here exactly once and an accepted one never
// does, so this is the one place that counts and logs a rejection. The count
// is exact; the log line is not, because the collector's log sampler can
// still drop it before it reaches the output, which is why the requests
// metric, and not the log, counts every rejection.
func (a *k8sAuth) reject(
	ctx context.Context,
	o outcome,
	senderErr error,
	reason, user string,
	detail error,
	extra ...zap.Field,
) error {
	a.telemetry.ExtensionK8sAuthRequests.Add(ctx, 1, a.measurements.forOutcome(o))

	fields := make([]zap.Field, 0, 5+len(extra))
	fields = append(fields, zap.String("outcome", string(o)), zap.String("reason", reason))
	if user != "" {
		fields = append(fields, zap.String("user", user))
	}
	// The address of the sender is what an operator needs to find it. A
	// receiver that did not set it leaves it out of the line.
	if addr := client.FromContext(ctx).Addr; addr != nil {
		fields = append(fields, zap.String("client_address", addr.String()))
	}
	fields = append(fields, extra...)
	if detail != nil {
		fields = append(fields, zap.String("error", detail.Error()))
	}
	a.logger.Warn(rejectedMessagePrefix+string(o), fields...)

	return senderErr
}

// rejectLookup logs and returns the rejection for a lookup that gave no answer
// of the API server. reasons name the review in the log line of a call that
// failed and of one the API server refused; the other cases have a fixed
// reason of their own, and no detail, because nothing of them comes from the
// API server.
//
// It is called once per request, so a burst of requests that shares one review
// still logs one line each.
func (a *k8sAuth) rejectLookup(
	ctx context.Context,
	err error,
	reasons failureReasons,
	user, token string,
	extra ...zap.Field,
) error {
	switch {
	case errors.Is(err, errLimited):
		return a.reject(ctx, outcomeLimited, errLimited, reasonRateLimited, user, nil, extra...)
	case errors.Is(err, errRequestGone):
		return a.reject(ctx, outcomeError, errUnavailable, reasonRequestCancelled, user, nil, extra...)
	case errors.Is(err, errShuttingDown):
		return a.reject(ctx, outcomeError, errUnavailable, reasonShuttingDown, user, nil, extra...)
	default:
		// A review the API server refused is named apart from any other failed
		// call: it means that the service account of the collector may not
		// create the review, which is a mistake of the deployment and not of
		// the cluster. The kind of the failure is asked of the error of the
		// client, which the review kept reachable behind its redacted text.
		reason := reasons.failed
		if apierrors.IsForbidden(err) {
			reason = reasons.forbidden
		}

		// What the API server said is logged with the token removed.
		detail := errors.New(redact(err.Error(), token))

		return a.reject(ctx, outcomeError, errUnavailable, reason, user, detail, extra...)
	}
}

// destinationFields names the destination of a request in a log line. The
// values come from the configuration or from the sender, never from the API
// server.
func destinationFields(attributes accessAttributes, token string) []zap.Field {
	fields := make([]zap.Field, 0, 2)
	if attributes.namespace != "" {
		fields = append(fields, zap.String("namespace", loggedValue(attributes.namespace, token)))
	}
	if attributes.name != "" {
		fields = append(fields, zap.String("name", loggedValue(attributes.name, token)))
	}

	return fields
}

// loggedValue prepares a destination value for a log line: a token the sender
// put in the header is removed, and a value longer than a Kubernetes name can
// be is cut, so that a sender cannot fill the log with one request. The value
// the SubjectAccessReview asks about is always the complete one.
func loggedValue(value, token string) string {
	value = redact(value, token)
	if cut, ok := cutRunes(value, maxLoggedValue); ok {
		return cut + truncatedMarker
	}

	return value
}

// cutRunes returns the first limit characters of value and reports whether it
// had more. It cuts between characters, so that the result stays valid UTF-8.
func cutRunes(value string, limit int) (string, bool) {
	count := 0
	for offset := range value {
		if count == limit {
			return value[:offset], true
		}
		count++
	}

	return value, false
}

// redact removes a token from a text that the API server provided, so that the
// token cannot reach a log line or an error.
func redact(text, token string) string {
	if token == "" {
		return text
	}

	return strings.ReplaceAll(text, token, redacted)
}
