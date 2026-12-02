// SPDX-License-Identifier: Apache-2.0

package k8sauthextension // import "github.com/openshift/redhat-opentelemetry-collector/extension/k8sauthextension"

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// The reasons a request is rejected for. A reason is a fixed string: it is
// logged, never returned to the sender, and carries nothing from the request.
const (
	reasonNoBearerToken    = "no bearer token"
	reasonNotAuthenticated = "token not authenticated"
	reasonWrongAudience    = "token audience mismatch"
	reasonReviewFailed     = "token review failed"
	// reasonReviewForbidden names a token review the API server refused: the
	// service account of the collector may not create one. It is told apart
	// from any other failed call, because it is a mistake of the deployment and
	// not of the cluster.
	reasonReviewForbidden = "token review forbidden"
	// reasonNotRunning names a request that arrived before the extension was
	// started or after it was shut down. Both are the same to a sender, and the
	// reason says no more than that there was no authenticator.
	reasonNotRunning = "authenticator not running"
	// reasonTokenNotForwarded names a request whose authorization header is not
	// the one its client details carry, so that the token the extension would
	// review is not the token a pipeline forwards.
	reasonTokenNotForwarded = "authorization header differs from the request metadata"
	// reasonTokenNotInMetadata names a request whose client details are
	// populated but carry no authorization header at all, so the token the
	// extension read came from the URL query and no pipeline forwards it.
	reasonTokenNotInMetadata = "authorization header is not in the request metadata"
	// reasonTokenUnreadable names a problem with the authorization header that
	// has no known cause, as reasonDestinationUnreadable does for a
	// destination header.
	reasonTokenUnreadable    = "authorization header not readable"
	reasonDestinationMissing = "destination header missing"
	// reasonDestinationInvalid names a destination value the extension does not
	// use: one that is not valid UTF-8, one that carries a control character,
	// or one longer than a Kubernetes name.
	reasonDestinationInvalid  = "destination header not valid"
	reasonDestinationRepeated = "destination header repeated"
	// reasonDestinationNotForwarded names a request whose destination header is
	// not the one its client details carry, so that the value the access check
	// would be about is not the value a pipeline forwards.
	reasonDestinationNotForwarded = "destination header differs from the request metadata"
	// reasonDestinationNotInMetadata names a request whose client details are
	// populated but carry no destination header at all, for the same reason as
	// reasonTokenNotInMetadata.
	reasonDestinationNotInMetadata = "destination header is not in the request metadata"
	// reasonDestinationUnreadable names a problem with a destination header
	// that has no known cause.
	reasonDestinationUnreadable = "destination not readable"
	reasonAccessDenied          = "access denied"
	reasonAccessReviewFailed    = "access review failed"
	// reasonAccessReviewForbidden names an access review the API server
	// refused, for the same reason as reasonReviewForbidden.
	reasonAccessReviewForbidden = "access review forbidden"
	// reasonRateLimited names a request the extension did not review, because
	// the limit of reviews is reached.
	reasonRateLimited = "review rate limit reached"
	// reasonRequestCancelled names a request that ended while it waited for a
	// review.
	reasonRequestCancelled = "request cancelled"
	// reasonShuttingDown names a request that waited for a review when the
	// extension was shut down.
	reasonShuttingDown = "authenticator shutting down"
)

// failureReasons name a review in the log line of a request the extension
// could not get an answer about: the reason of a call that failed, and the
// reason of one the API server refused.
type failureReasons struct {
	failed    string
	forbidden string
}

var (
	tokenReviewReasons  = failureReasons{failed: reasonReviewFailed, forbidden: reasonReviewForbidden}
	accessReviewReasons = failureReasons{failed: reasonAccessReviewFailed, forbidden: reasonAccessReviewForbidden}
)

// reviewError is a review that could not be made: a text that is safe to log
// and the error of the client it came from.
//
// The two are kept apart on purpose. Everything a caller logs comes from the
// text, which already has the token of the request removed, while the cause
// stays reachable for a question about its kind, for example whether the API
// server refused the call. A caller must not log the cause.
type reviewError struct {
	text  string
	cause error
}

// Error returns the text of the failure, with the token removed.
func (e *reviewError) Error() string {
	return e.text
}

// Unwrap returns the error of the client, so that apierrors can be asked what
// kind of failure it was. Its text is not redacted and is never logged.
func (e *reviewError) Unwrap() error {
	return e.cause
}

// redactedError returns a review that could not be made as the error its
// caller logs: the text of err with the token of the request removed, and err
// itself as the cause.
func redactedError(err error, token string) error {
	return &reviewError{text: redact(err.Error(), token), cause: err}
}

// tokenResult is the definite answer of the API server about a token. It is
// shared between requests and may be cached, so it is never changed after
// reviewToken returns it.
type tokenResult struct {
	// authenticated reports whether the token belongs to a known user.
	authenticated bool
	// id is the identity of the user, set when authenticated is true.
	id *identity
	// reason names why an unauthenticated token was rejected.
	reason string
	// user is the name of the user the API server authenticated, set only for a
	// rejection where it knew the user: a token of another audience. It is
	// logged, never returned to the sender.
	user string
	// detail is what the API server said about an unauthenticated token, with
	// the token removed. It is logged, never returned to the sender.
	detail string
}

// accessAttributes are the parts of an access check that belong to one request:
// the destination the sender writes to.
type accessAttributes struct {
	namespace string
	name      string
}

// accessResult is the decision of the API server about one access check. It is
// shared between requests and may be cached, so it is never changed after
// reviewAccess returns it.
type accessResult struct {
	// allowed reports whether the user may take the action.
	allowed bool
	// reason is what the API server said about a decision that is not allowed:
	// its reason and its evaluation error. It is logged, never returned to the
	// sender.
	reason string
}

// reviewer checks bearer tokens with the Kubernetes TokenReview API and access
// with the Kubernetes SubjectAccessReview API.
type reviewer struct {
	client    kubernetes.Interface
	audiences []string
	// access holds the resource attributes every access check asks about: the
	// group, the resource and the verb. The namespace and the name come from
	// each request.
	access authorizationv1.ResourceAttributes
}

// reviewToken asks the API server about a token.
//
// It returns an error only when the answer of the API server cannot be used: the
// call failed, or it reported that the token could not be checked. A token that
// the API server rejected is a result with authenticated false and no error.
// Every API-provided text in the result or in the error has the token removed.
func (r *reviewer) reviewToken(ctx context.Context, token string) (tokenResult, error) {
	review := &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{
			Token:     token,
			Audiences: r.audiences,
		},
	}

	reviewed, err := r.client.AuthenticationV1().TokenReviews().Create(ctx, review, metav1.CreateOptions{})
	if err != nil {
		return tokenResult{}, redactedError(fmt.Errorf("the token review call failed: %w", err), token)
	}

	status := reviewed.Status
	if !status.Authenticated {
		return tokenResult{
			reason: reasonNotAuthenticated,
			detail: redact(status.Error, token),
		}, nil
	}

	// The API type says that an error in the status means the token could not be
	// checked, so an authenticated token with an error set is no answer at all.
	if status.Error != "" {
		return tokenResult{}, fmt.Errorf("the token review reported an error: %s", redact(status.Error, token))
	}
	if status.User.Username == "" {
		return tokenResult{}, errors.New("the token review returned no user name")
	}

	// The API type asks a client that sends audiences to check that the
	// authenticator returned a compatible one, so that a token is not accepted
	// by an API server that ignores audiences.
	if len(r.audiences) > 0 && !shareValue(r.audiences, status.Audiences) {
		// The API server did authenticate this user, so the log line can name
		// it, which is what an operator needs to find the wrong sender.
		return tokenResult{reason: reasonWrongAudience, user: status.User.Username}, nil
	}

	return tokenResult{authenticated: true, id: newIdentity(status.User)}, nil
}

// reviewAccess asks the API server whether the user may take the configured
// action on the destination of the request.
//
// It returns an error only when the answer of the API server cannot be used: the
// call failed, or the answer both allowed and denied the request. A denied
// request is a result with allowed false and no error.
//
// The SubjectAccessReview carries the destination the sender named, and a
// sender is free to put its own token in that header, so the destination and
// every API text about it must be treated as a secret the sender chose: the
// caller passes them through redact before logging them, never returns them to
// the sender, and a cache must not hold them unhashed. The result and the error
// of this call carry the API text as it arrived.
func (r *reviewer) reviewAccess(ctx context.Context, id *identity, a accessAttributes) (accessResult, error) {
	review := &authorizationv1.SubjectAccessReview{Spec: r.accessSpec(id, a)}

	reviewed, err := r.client.AuthorizationV1().SubjectAccessReviews().Create(ctx, review, metav1.CreateOptions{})
	if err != nil {
		return accessResult{}, fmt.Errorf("the access review call failed: %w", err)
	}

	status := reviewed.Status
	// The API type says that denied is false whenever allowed is true, so an
	// answer that is both is no decision and must not be cached.
	if status.Allowed && status.Denied {
		return accessResult{}, errors.New("the access review both allowed and denied the request")
	}
	if status.Allowed {
		// An evaluation error next to an allowed decision means that one
		// authorizer failed while another allowed the request; it stands.
		return accessResult{allowed: true}, nil
	}

	return accessResult{reason: accessReason(status)}, nil
}

// accessSpec builds what the extension asks the API server about: the identity
// of the user and the resource attributes of the check, with the destination of
// this request. Nothing in it shares memory with the identity, which is shared
// between requests, nor with the fixed attributes of the reviewer.
func (r *reviewer) accessSpec(id *identity, a accessAttributes) authorizationv1.SubjectAccessReviewSpec {
	attributes := r.access
	attributes.Namespace = a.namespace
	attributes.Name = a.name

	return authorizationv1.SubjectAccessReviewSpec{
		User:               id.user.Username,
		UID:                id.user.UID,
		Groups:             slices.Clone(id.user.Groups),
		Extra:              accessExtra(id.user.Extra),
		ResourceAttributes: &attributes,
	}
}

// accessReason joins what the API server said about a decision that is not
// allowed. Both parts are optional: an authorizer that has no opinion says
// nothing at all.
func accessReason(status authorizationv1.SubjectAccessReviewStatus) string {
	parts := make([]string, 0, 2)
	for _, part := range []string{status.Reason, status.EvaluationError} {
		if part != "" {
			parts = append(parts, part)
		}
	}

	return strings.Join(parts, ": ")
}

// accessExtra converts the extra details of the user to the type the
// SubjectAccessReview spec uses; the two types differ only in their package.
func accessExtra(extra map[string]authenticationv1.ExtraValue) map[string]authorizationv1.ExtraValue {
	if len(extra) == 0 {
		return nil
	}

	converted := make(map[string]authorizationv1.ExtraValue, len(extra))
	for key, values := range extra {
		converted[key] = authorizationv1.ExtraValue(slices.Clone(values))
	}

	return converted
}

// shareValue reports whether the two lists have at least one value in common.
func shareValue(a, b []string) bool {
	return slices.ContainsFunc(b, func(value string) bool {
		return slices.Contains(a, value)
	})
}
