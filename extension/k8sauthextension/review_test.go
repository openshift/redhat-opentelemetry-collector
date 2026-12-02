// SPDX-License-Identifier: Apache-2.0

package k8sauthextension

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	authenticationv1client "k8s.io/client-go/kubernetes/typed/authentication/v1"
	authorizationv1client "k8s.io/client-go/kubernetes/typed/authorization/v1"
	k8stesting "k8s.io/client-go/testing"
)

// tokenReviewReactor answers every TokenReview create with status.
func tokenReviewReactor(status authenticationv1.TokenReviewStatus) k8stesting.ReactionFunc {
	return func(action k8stesting.Action) (bool, runtime.Object, error) {
		create, ok := action.(k8stesting.CreateAction)
		if !ok {
			return true, nil, errors.New("not a create action")
		}
		review, ok := create.GetObject().(*authenticationv1.TokenReview)
		if !ok {
			return true, nil, errors.New("not a token review")
		}
		answer := review.DeepCopy()
		answer.Status = status
		return true, answer, nil
	}
}

// accessReviewReactor answers every SubjectAccessReview create with status.
func accessReviewReactor(status authorizationv1.SubjectAccessReviewStatus) k8stesting.ReactionFunc {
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
		answer.Status = status
		return true, answer, nil
	}
}

// failingReactor answers every review create with err.
func failingReactor(err error) k8stesting.ReactionFunc {
	return func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, err
	}
}

// panicReactor panics with value instead of answering, which is what a bug in
// a review looks like from the outside.
func panicReactor(value any) k8stesting.ReactionFunc {
	return func(k8stesting.Action) (bool, runtime.Object, error) {
		panic(value)
	}
}

// The resources of the two reviews, each in the API group the API server names
// it under when it refuses to create one.
var (
	tokenReviewResource = schema.GroupResource{
		Group:    "authentication.k8s.io",
		Resource: "tokenreviews",
	}
	accessReviewResource = schema.GroupResource{
		Group:    "authorization.k8s.io",
		Resource: "subjectaccessreviews",
	}
)

// forbiddenReactor answers every review create with what the API server
// returns when the service account of the collector may not create it, which
// is the likeliest mistake of a first deployment.
func forbiddenReactor(resource schema.GroupResource, message string) k8stesting.ReactionFunc {
	return failingReactor(apierrors.NewForbidden(resource, "", errors.New(message)))
}

// reactorOnce answers the first review call with first and every later one
// with rest, which is how a test lets the API server fail after it answered.
func reactorOnce(first, rest k8stesting.ReactionFunc) k8stesting.ReactionFunc {
	var (
		mu       sync.Mutex
		answered bool
	)

	return func(action k8stesting.Action) (bool, runtime.Object, error) {
		mu.Lock()
		answer := rest
		if !answered {
			answered, answer = true, first
		}
		mu.Unlock()

		return answer(action)
	}
}

func newFakeClient(reactor k8stesting.ReactionFunc) *fake.Clientset {
	client := fake.NewClientset()
	client.PrependReactor("create", "tokenreviews", reactor)
	return client
}

// withAccessReviews answers every SubjectAccessReview create of client with
// reactor and returns the client.
func withAccessReviews(client *fake.Clientset, reactor k8stesting.ReactionFunc) *fake.Clientset {
	client.PrependReactor("create", "subjectaccessreviews", reactor)
	return client
}

// reviewGate holds the review calls of a client, so that a test can act while
// a review is running. Every call reports the context it was given and then
// waits for the test to let it through or for that context to end, which is
// what a real client does when a review times out or the extension shuts down.
//
// Its channels belong to the bubble of the test that builds it, so a gate is
// built inside the bubble it is used in.
type reviewGate struct {
	entered chan context.Context
	release chan struct{}
}

func newReviewGate() *reviewGate {
	return &reviewGate{
		// The buffer takes every call a test starts, so that a call reports
		// itself without waiting for the test to read it.
		entered: make(chan context.Context, 64),
		release: make(chan struct{}),
	}
}

// hold blocks one review call.
func (g *reviewGate) hold(ctx context.Context) error {
	g.entered <- ctx

	select {
	case <-g.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// open lets every call that waits, and every later call, through.
func (g *reviewGate) open() {
	close(g.release)
}

// started returns the context of every call that entered the gate since the
// last time it was asked.
func (g *reviewGate) started() []context.Context {
	contexts := make([]context.Context, 0, len(g.entered))
	for {
		select {
		case ctx := <-g.entered:
			contexts = append(contexts, ctx)
		default:
			return contexts
		}
	}
}

// gatedClient is a client whose review calls are held by a gate. A gate that is
// not set lets the calls of that kind through.
type gatedClient struct {
	kubernetes.Interface
	tokens *reviewGate
	access *reviewGate
}

// gateReviews returns client with its token reviews held by tokens and its
// access reviews held by access. Either gate may be nil.
func gateReviews(client kubernetes.Interface, tokens, access *reviewGate) kubernetes.Interface {
	return gatedClient{Interface: client, tokens: tokens, access: access}
}

func (c gatedClient) AuthenticationV1() authenticationv1client.AuthenticationV1Interface {
	inner := c.Interface.AuthenticationV1()
	if c.tokens == nil {
		return inner
	}

	return gatedAuthentication{AuthenticationV1Interface: inner, gate: c.tokens}
}

func (c gatedClient) AuthorizationV1() authorizationv1client.AuthorizationV1Interface {
	inner := c.Interface.AuthorizationV1()
	if c.access == nil {
		return inner
	}

	return gatedAuthorization{AuthorizationV1Interface: inner, gate: c.access}
}

type gatedAuthentication struct {
	authenticationv1client.AuthenticationV1Interface
	gate *reviewGate
}

func (a gatedAuthentication) TokenReviews() authenticationv1client.TokenReviewInterface {
	return gatedTokenReviews{
		TokenReviewInterface: a.AuthenticationV1Interface.TokenReviews(),
		gate:                 a.gate,
	}
}

type gatedTokenReviews struct {
	authenticationv1client.TokenReviewInterface
	gate *reviewGate
}

func (r gatedTokenReviews) Create(
	ctx context.Context,
	review *authenticationv1.TokenReview,
	opts metav1.CreateOptions,
) (*authenticationv1.TokenReview, error) {
	if err := r.gate.hold(ctx); err != nil {
		return nil, err
	}

	return r.TokenReviewInterface.Create(ctx, review, opts)
}

type gatedAuthorization struct {
	authorizationv1client.AuthorizationV1Interface
	gate *reviewGate
}

func (a gatedAuthorization) SubjectAccessReviews() authorizationv1client.SubjectAccessReviewInterface {
	return gatedAccessReviews{
		SubjectAccessReviewInterface: a.AuthorizationV1Interface.SubjectAccessReviews(),
		gate:                         a.gate,
	}
}

type gatedAccessReviews struct {
	authorizationv1client.SubjectAccessReviewInterface
	gate *reviewGate
}

func (r gatedAccessReviews) Create(
	ctx context.Context,
	review *authorizationv1.SubjectAccessReview,
	opts metav1.CreateOptions,
) (*authorizationv1.SubjectAccessReview, error) {
	if err := r.gate.hold(ctx); err != nil {
		return nil, err
	}

	return r.SubjectAccessReviewInterface.Create(ctx, review, opts)
}

// createdObjects returns the object of every create action for resource.
func createdObjects(t *testing.T, client *fake.Clientset, resource string) []runtime.Object {
	t.Helper()

	objects := []runtime.Object{}
	for _, action := range client.Actions() {
		if action.GetResource().Resource != resource {
			continue
		}
		create, ok := action.(k8stesting.CreateAction)
		require.True(t, ok, "unexpected action %v", action)
		objects = append(objects, create.GetObject())
	}
	return objects
}

// tokenReviewSpecs returns the spec of every TokenReview the client was asked to create.
func tokenReviewSpecs(t *testing.T, client *fake.Clientset) []authenticationv1.TokenReviewSpec {
	t.Helper()

	specs := []authenticationv1.TokenReviewSpec{}
	for _, object := range createdObjects(t, client, "tokenreviews") {
		review, ok := object.(*authenticationv1.TokenReview)
		require.True(t, ok, "unexpected object %v", object)
		specs = append(specs, review.Spec)
	}
	return specs
}

// accessReviewSpecs returns the spec of every SubjectAccessReview the client
// was asked to create.
func accessReviewSpecs(t *testing.T, client *fake.Clientset) []authorizationv1.SubjectAccessReviewSpec {
	t.Helper()

	specs := []authorizationv1.SubjectAccessReviewSpec{}
	for _, object := range createdObjects(t, client, "subjectaccessreviews") {
		review, ok := object.(*authorizationv1.SubjectAccessReview)
		require.True(t, ok, "unexpected object %v", object)
		specs = append(specs, review.Spec)
	}
	return specs
}

func TestReviewToken(t *testing.T) {
	t.Parallel()

	authenticated := authenticationv1.TokenReviewStatus{
		Authenticated: true,
		User: authenticationv1.UserInfo{
			Username: "system:serviceaccount:team-a:agent",
			// The API server puts every service account in this group, so a
			// real answer about a service account token carries it.
			Groups: []string{"system:serviceaccounts"},
		},
	}

	t.Run("authenticated token", func(t *testing.T) {
		t.Parallel()

		client := newFakeClient(tokenReviewReactor(authenticated))
		r := &reviewer{client: client}

		result, err := r.reviewToken(t.Context(), "secret-token")
		require.NoError(t, err)
		require.True(t, result.authenticated)
		require.Equal(t, "system:serviceaccount:team-a:agent", result.id.user.Username)
		require.Equal(t, []authenticationv1.TokenReviewSpec{{Token: "secret-token"}}, tokenReviewSpecs(t, client))
	})

	t.Run("configured audiences are sent and checked", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name            string
			statusAudiences []string
			authenticated   bool
		}{
			{name: "matching audience", statusAudiences: []string{"otel-gateway"}, authenticated: true},
			{name: "one matching audience of several", statusAudiences: []string{"other", "otel-gateway"}, authenticated: true},
			{name: "no audience", statusAudiences: nil, authenticated: false},
			{name: "empty audience list", statusAudiences: []string{}, authenticated: false},
			{name: "other audience", statusAudiences: []string{"other"}, authenticated: false},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				status := authenticated
				status.Audiences = tt.statusAudiences
				client := newFakeClient(tokenReviewReactor(status))
				r := &reviewer{client: client, audiences: []string{"otel-gateway"}}

				result, err := r.reviewToken(t.Context(), "secret-token")
				require.NoError(t, err)
				require.Equal(t, tt.authenticated, result.authenticated)
				if tt.authenticated {
					require.Empty(t, result.user, "an accepted token carries its user in the identity")
				} else {
					require.Equal(t, "system:serviceaccount:team-a:agent", result.user,
						"the user the API server authenticated is kept for the log line")
				}
				require.Equal(t, []authenticationv1.TokenReviewSpec{{
					Token:     "secret-token",
					Audiences: []string{"otel-gateway"},
				}}, tokenReviewSpecs(t, client))
			})
		}
	})

	t.Run("status audiences are ignored when none are configured", func(t *testing.T) {
		t.Parallel()

		status := authenticated
		status.Audiences = []string{"some-other-audience"}
		client := newFakeClient(tokenReviewReactor(status))
		r := &reviewer{client: client}

		result, err := r.reviewToken(t.Context(), "secret-token")
		require.NoError(t, err)
		require.True(t, result.authenticated)
		require.Nil(t, tokenReviewSpecs(t, client)[0].Audiences, "no audience is sent when none is configured")
	})

	t.Run("token not authenticated", func(t *testing.T) {
		t.Parallel()

		client := newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
			Authenticated: false,
			Error:         "token lookup of secret-token failed",
		}))
		r := &reviewer{client: client}

		result, err := r.reviewToken(t.Context(), "secret-token")
		require.NoError(t, err, "a rejected token is not an error")
		require.False(t, result.authenticated)
		require.NotEmpty(t, result.reason)
		require.NotContains(t, result.detail, "secret-token", "the API detail is redacted")
		require.Contains(t, result.detail, "[REDACTED]")
	})

	t.Run("the API call fails", func(t *testing.T) {
		t.Parallel()

		client := newFakeClient(failingReactor(errors.New("connection refused")))
		r := &reviewer{client: client}

		_, err := r.reviewToken(t.Context(), "secret-token")
		require.Error(t, err, "a failed API call must fail closed")
	})

	t.Run("authenticated with an error set", func(t *testing.T) {
		t.Parallel()

		client := newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
			Authenticated: true,
			User:          authenticationv1.UserInfo{Username: "alice"},
			Error:         "the token could not be checked",
		}))
		r := &reviewer{client: client}

		_, err := r.reviewToken(t.Context(), "secret-token")
		require.Error(t, err, "an error in the status means the token was not checked")
	})

	t.Run("authenticated without a user name", func(t *testing.T) {
		t.Parallel()

		client := newFakeClient(tokenReviewReactor(authenticationv1.TokenReviewStatus{
			Authenticated: true,
		}))
		r := &reviewer{client: client}

		_, err := r.reviewToken(t.Context(), "secret-token")
		require.Error(t, err)
	})
}

// testReviewer returns a reviewer that answers access reviews with reactor and
// asks about the fixed resource attributes of the tests.
func testReviewer(reactor k8stesting.ReactionFunc) (*reviewer, *fake.Clientset) {
	client := withAccessReviews(fake.NewClientset(), reactor)

	return &reviewer{
		client: client,
		access: authorizationv1.ResourceAttributes{
			Group:    "telemetry.opentelemetry.io",
			Resource: "traces",
			Verb:     "create",
		},
	}, client
}

func TestReviewAccess(t *testing.T) {
	t.Parallel()

	id := newIdentity(authenticationv1.UserInfo{
		Username: "system:serviceaccount:team-a:agent",
		UID:      "11111111-2222-3333-4444-555555555555",
		Groups:   []string{"system:serviceaccounts", "system:authenticated"},
		Extra: map[string]authenticationv1.ExtraValue{
			"authentication.kubernetes.io/pod-name": {"agent-0"},
		},
	})

	t.Run("the spec carries the identity and the resource attributes", func(t *testing.T) {
		t.Parallel()

		r, client := testReviewer(accessReviewReactor(authorizationv1.SubjectAccessReviewStatus{Allowed: true}))

		result, err := r.reviewAccess(t.Context(), id, accessAttributes{namespace: "team-a", name: "gateway"})
		require.NoError(t, err)
		require.True(t, result.allowed)
		require.Equal(t, []authorizationv1.SubjectAccessReviewSpec{{
			User:   "system:serviceaccount:team-a:agent",
			UID:    "11111111-2222-3333-4444-555555555555",
			Groups: []string{"system:serviceaccounts", "system:authenticated"},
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
		}}, accessReviewSpecs(t, client))
	})

	t.Run("the spec shares no memory with the identity or the reviewer", func(t *testing.T) {
		t.Parallel()

		r, _ := testReviewer(accessReviewReactor(authorizationv1.SubjectAccessReviewStatus{Allowed: true}))

		spec := r.accessSpec(id, accessAttributes{namespace: "team-a", name: "gateway"})
		spec.Groups[0] = "changed"
		spec.Extra["authentication.kubernetes.io/pod-name"][0] = "changed"
		spec.ResourceAttributes.Verb = "changed"

		require.Equal(t, []string{"system:serviceaccounts", "system:authenticated"}, id.user.Groups,
			"the identity is shared between requests and must not change")
		require.Equal(t, authenticationv1.ExtraValue{"agent-0"},
			id.user.Extra["authentication.kubernetes.io/pod-name"])
		require.Equal(t, "create", r.access.Verb, "the fixed attributes must not change")

		// The next request gets the identity and the fixed attributes as they were.
		next := r.accessSpec(id, accessAttributes{})
		require.Equal(t, []string{"system:serviceaccounts", "system:authenticated"}, next.Groups)
		require.Equal(t, "create", next.ResourceAttributes.Verb)
		require.Empty(t, next.ResourceAttributes.Namespace)
	})

	t.Run("decisions", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name    string
			status  authorizationv1.SubjectAccessReviewStatus
			allowed bool
			reason  string
		}{
			{
				name:    "allowed",
				status:  authorizationv1.SubjectAccessReviewStatus{Allowed: true},
				allowed: true,
			},
			{
				name: "allowed with an evaluation error",
				status: authorizationv1.SubjectAccessReviewStatus{
					Allowed:         true,
					EvaluationError: "one authorizer failed",
				},
				allowed: true,
			},
			{
				name:   "no opinion",
				status: authorizationv1.SubjectAccessReviewStatus{},
			},
			{
				name: "denied with a reason",
				status: authorizationv1.SubjectAccessReviewStatus{
					Denied: true,
					Reason: "no RoleBinding for this user",
				},
				reason: "no RoleBinding for this user",
			},
			{
				name: "denied with an evaluation error",
				status: authorizationv1.SubjectAccessReviewStatus{
					EvaluationError: "the webhook authorizer timed out",
				},
				reason: "the webhook authorizer timed out",
			},
			{
				name: "denied with a reason and an evaluation error",
				status: authorizationv1.SubjectAccessReviewStatus{
					Reason:          "no RoleBinding for this user",
					EvaluationError: "the webhook authorizer timed out",
				},
				reason: "no RoleBinding for this user: the webhook authorizer timed out",
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				r, _ := testReviewer(accessReviewReactor(tt.status))

				result, err := r.reviewAccess(t.Context(), id, accessAttributes{namespace: "team-a"})
				require.NoError(t, err, "a decision of the API server is not an error")
				require.Equal(t, tt.allowed, result.allowed)
				require.Equal(t, tt.reason, result.reason)
			})
		}
	})

	t.Run("the API call fails", func(t *testing.T) {
		t.Parallel()

		r, _ := testReviewer(failingReactor(errors.New("connection refused")))

		_, err := r.reviewAccess(t.Context(), id, accessAttributes{namespace: "team-a"})
		require.Error(t, err, "a failed API call must fail closed")
	})

	t.Run("allowed and denied at the same time", func(t *testing.T) {
		t.Parallel()

		r, _ := testReviewer(accessReviewReactor(authorizationv1.SubjectAccessReviewStatus{
			Allowed: true,
			Denied:  true,
		}))

		_, err := r.reviewAccess(t.Context(), id, accessAttributes{namespace: "team-a"})
		require.Error(t, err, "a contradictory answer is no decision and must not be cached")
	})
}

func TestAccessExtra(t *testing.T) {
	t.Parallel()

	require.Nil(t, accessExtra(nil), "no extra details means no extra in the spec")
	require.Nil(t, accessExtra(map[string]authenticationv1.ExtraValue{}))

	extra := map[string]authenticationv1.ExtraValue{
		"authentication.kubernetes.io/pod-name": {"agent-0"},
		"authentication.kubernetes.io/node-name": {
			"worker-1",
			"worker-2",
		},
	}
	converted := accessExtra(extra)
	require.Equal(t, map[string]authorizationv1.ExtraValue{
		"authentication.kubernetes.io/pod-name":  {"agent-0"},
		"authentication.kubernetes.io/node-name": {"worker-1", "worker-2"},
	}, converted)

	converted["authentication.kubernetes.io/pod-name"][0] = "changed"
	require.Equal(t, authenticationv1.ExtraValue{"agent-0"},
		extra["authentication.kubernetes.io/pod-name"], "the values are copied")
}

func TestReviewTokenNeverLeaksTheToken(t *testing.T) {
	t.Parallel()

	const token = "secret-token"

	tests := []struct {
		name    string
		reactor k8stesting.ReactionFunc
	}{
		{
			name:    "API error carrying the token",
			reactor: failingReactor(errors.New("post of token " + token + " failed")),
		},
		{
			name: "status error carrying the token",
			reactor: tokenReviewReactor(authenticationv1.TokenReviewStatus{
				Authenticated: true,
				User:          authenticationv1.UserInfo{Username: "alice"},
				Error:         "token " + token + " could not be checked",
			}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := &reviewer{client: newFakeClient(tt.reactor)}

			_, err := r.reviewToken(t.Context(), token)
			require.Error(t, err)
			require.NotContains(t, err.Error(), token)
			require.Contains(t, err.Error(), "[REDACTED]")
		})
	}
}

// TestReviewTokenKeepsTheCause pins that a failed token review hands the
// caller an error whose text is safe to log and whose cause can still be
// asked about: the extension tells a review the service account may not create
// apart from any other failure, without letting the text of the API server out
// unredacted.
func TestReviewTokenKeepsTheCause(t *testing.T) {
	t.Parallel()

	const token = "secret-token"

	t.Run("a forbidden call", func(t *testing.T) {
		t.Parallel()

		r := &reviewer{client: newFakeClient(
			forbiddenReactor(tokenReviewResource, "the token "+token+" was rejected"))}

		_, err := r.reviewToken(t.Context(), token)
		require.Error(t, err)
		require.True(t, apierrors.IsForbidden(err), "the cause of the failure is reachable")
		require.NotContains(t, err.Error(), token, "the text of the API server is redacted")
		require.Contains(t, err.Error(), redacted)
	})

	t.Run("any other failed call", func(t *testing.T) {
		t.Parallel()

		r := &reviewer{client: newFakeClient(failingReactor(errors.New("connection refused")))}

		_, err := r.reviewToken(t.Context(), token)
		require.Error(t, err)
		require.False(t, apierrors.IsForbidden(err))
	})
}
