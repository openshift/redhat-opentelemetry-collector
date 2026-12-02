// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package k8sauthextension

import (
	"encoding/base64"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	corev1 "k8s.io/api/core/v1"
)

// The manifests of the authentication test. The namespace is the one file
// directly under authnDir; every collector has a directory of its own, named
// after it.
const (
	authnDir = "testdata/e2e/authentication"
	// authnNamespacePrefix starts the namespace of the test; the test ID ends
	// it, so that two runs never share a namespace.
	authnNamespacePrefix = "k8sauth-authn-"
	// holderName is the pod whose token the test keeps using after the pod is
	// gone, and the service account of that pod.
	holderName = "holder"
	// holderExporterID is the exporter of the sender that presents the holder's
	// token.
	holderExporterID = "otlp/holder"
	// gatewayAudience is the audience of the second pair of receivers of the
	// gateway. A token for it is no token for the API server, and the other way
	// round.
	gatewayAudience = "k8sauth-e2e-gateway"
)

// What the error of a rejected export holds. The code or status tells the case
// apart, the text is the extension's fixed one for a token it did not accept;
// matching both is what keeps a TLS or a DNS fault from passing as a rejection.
//
// Over HTTP a token the gateway did not accept is 401, and it stays 401 with
// the fix in the collector core (PR 16518): that fix gives an access denial
// 403, a destination the gateway cannot use 400 and a check it could not reach
// 503, so of the expectations of these tests only deniedHTTP changes.
const (
	unauthenticatedGRPC = "code = Unauthenticated desc = authentication failed"
	unauthenticatedHTTP = "HTTP Status Code 401, Message=authentication failed"
)

// How long the test waits for the cluster.
//
// arriveTimeout and rejectTimeout bound a whole phase rather than one case of
// it: every exporter of a sender sends from the moment the sender starts, so
// the cases of a phase wait next to each other, not one after the other. A
// fault that hits every case therefore costs a phase its timeout once, and a
// failing run stays well inside the timeout of the test binary.
const (
	// arriveTimeout bounds the wait for the data of the accepted cases.
	arriveTimeout = 2 * time.Minute
	// rejectTimeout bounds the wait for the drop lines of the rejected cases.
	rejectTimeout = 2 * time.Minute
	// priorArriveTimeout bounds the wait of a check that only needs to know
	// that the sender has been sending at all: the last phase and the deleted
	// pod step. In a full run the data is at the sink already and the wait is
	// over at once; the short timeout is for a run of such a phase alone, under
	// a subtest filter.
	priorArriveTimeout = 30 * time.Second
	// holderRejectTimeout bounds the wait for the rejection of the deleted
	// pod's token. The API server keeps an accepted token for 10 seconds and
	// the gateway for its cache lifetime, so the rejection is due about 15
	// seconds after the pod is gone; the timeout leaves room beyond that.
	holderRejectTimeout = time.Minute
	// pollInterval is how often the test looks at its sink and at the log.
	pollInterval = time.Second
)

// TestE2EAuthentication checks what the gateway does with the token of every
// sender: it accepts the token of a running pod, for its own audience and for
// the audience of the receivers it arrives on, and it rejects a missing token,
// a token that is none, a token for the other audience and the token of a pod
// that is gone.
//
// The test runs in phases rather than case by case, so that no check depends on
// where a case sits in a table:
//
//  1. every accepted case arrived, with the identity of the token it presented;
//  2. every rejected case has its drop line with the expected error;
//  3. the token of the holder pod stops being accepted once the pod is gone;
//  4. last, nothing of a rejected case is at the sink, and no accepted case but
//     the holder's has a drop line. By then every accepted case has arrived, so
//     the sender has been sending the whole time: an empty sink means the
//     gateway rejected the case, not that nothing was sent.
func TestE2EAuthentication(t *testing.T) {
	e := newEnv(t)
	sink := startSink(t)

	namespace := authnNamespacePrefix + e.testID
	// The senders name the gateway by the full name of its Service, so that
	// name must be in the certificate. The shorter forms are in it as well, so
	// that the certificate also fits a sender that resolves the Service by one
	// of them.
	caPEM, certPEM, keyPEM := newServerCert(t,
		gatewayName,
		gatewayName+"."+namespace,
		gatewayName+"."+namespace+".svc",
		gatewayName+"."+namespace+".svc.cluster.local",
	)

	e.createFromDir(t, authnDir, nil)

	// The holder comes before the senders: one of them sends with a token that
	// is bound to the holder's pod, so that pod has to be running, and on a
	// node, before the token can be asked for.
	e.createFromDir(t, filepath.Join(authnDir, holderName), nil)
	holderPod := e.waitPodRunning(t, namespace, holderName)
	holderToken := e.podBoundToken(t, namespace, holderName, holderName)

	e.createCollector(t, filepath.Join(authnDir, gatewayName), map[string]string{
		"ServerCert":      base64.StdEncoding.EncodeToString(certPEM),
		"ServerKey":       base64.StdEncoding.EncodeToString(keyPEM),
		"GatewayAudience": gatewayAudience,
	})
	e.createCollector(t, filepath.Join(authnDir, senderName), map[string]string{
		"CACert":          base64.StdEncoding.EncodeToString(caPEM),
		"GatewayAudience": gatewayAudience,
		// The Secret carries its files base64-encoded. The token goes no
		// further than the manifest: nothing the test prints holds it.
		"HolderToken": base64.StdEncoding.EncodeToString([]byte(holderToken)),
	})

	// This test has one sender, whose objects and whose stamp are both the
	// plain sender name.
	sender := newSenderRef(e.testID, senderName, senderName)
	senderPod := e.senderPod(t, namespace, sender.selector)
	senderAccount := e.serviceAccount(t, namespace, senderName)
	holderAccount := e.serviceAccount(t, namespace, holderName)

	// The accepted cases, with the identity the gateway has to report for each:
	// the service account of the token and the pod the token is bound to. The
	// gateway of this test runs no access check, so the destination of every
	// case, the last field, is empty: auth.authorized.namespace has to be
	// absent.
	accepted := []acceptedCase{
		{"own_token_grpc", "otlp/default", senderAccount, senderPod, ""},
		{"own_token_http", "otlphttp/default", senderAccount, senderPod, ""},
		{"audience_token_grpc", "otlp/audience", senderAccount, senderPod, ""},
		{"audience_token_http", "otlphttp/audience", senderAccount, senderPod, ""},
		// The holder's token names the holder's service account and pod, not
		// the sender's, although the sender is what presents it.
		{"holder_token_grpc", holderExporterID, holderAccount, holderPod, ""},
	}

	rejected := []rejectedCase{
		{"no_token_grpc", "otlp/no-token", unauthenticatedGRPC},
		{"no_token_http", "otlphttp/no-token", unauthenticatedHTTP},
		{"invalid_token_grpc", "otlp/invalid-token", unauthenticatedGRPC},
		{"invalid_token_http", "otlphttp/invalid-token", unauthenticatedHTTP},
		{"audience_token_on_default_grpc", "otlp/audience-token-on-default", unauthenticatedGRPC},
		{"audience_token_on_default_http", "otlphttp/audience-token-on-default", unauthenticatedHTTP},
		{"default_token_on_audience_grpc", "otlp/default-token-on-audience", unauthenticatedGRPC},
		{"default_token_on_audience_http", "otlphttp/default-token-on-audience", unauthenticatedHTTP},
	}

	t.Run("accepted", func(t *testing.T) {
		runAccepted(t, sink, sender, accepted, arriveTimeout)
	})

	t.Run("rejected", func(t *testing.T) {
		runRejected(t, e, namespace, sender, rejected, rejectTimeout)
	})

	t.Run("deleted_pod_grpc", func(t *testing.T) {
		// The holder's data has to have arrived before the deletion, or the
		// rejection that follows says nothing. The wait is over at once in a
		// full run, where the accepted phase has seen that data already; it is
		// what gives this step its meaning when it runs alone, under a subtest
		// filter.
		requireArrived(t, sink, sender, holderExporterID, priorArriveTimeout)

		// Reading the log once here says that the holder's token was accepted
		// all along, so the rejection that follows is the deletion's doing and
		// not something that was there from the start.
		log, err := e.collectorLog(t.Context(), namespace, sender.selector)
		require.NoError(t, err, "failed to read the log of the sender")
		require.Falsef(t, dropped(log, holderExporterID),
			"the gateway rejected the data of %s while the holder pod was running: %q",
			holderExporterID, dropErrors(log, holderExporterID))

		deleted := time.Now()
		e.deletePodAndWait(t, namespace, holderName)
		requireRejected(t, e, namespace, sender, holderExporterID, unauthenticatedGRPC, holderRejectTimeout)
		t.Logf("the gateway rejected the token of the deleted pod %s %s after the deletion "+
			"(the log is read every %s)", holderName, time.Since(deleted).Round(time.Second), pollInterval)
	})

	t.Run("nothing_arrived", func(t *testing.T) {
		// The holder is the one accepted case that is rejected later in the
		// run, by the step above, so its drop line is expected.
		runNothingArrived(t, e, sink, namespace, sender, accepted, rejected, holderExporterID)
	})
}

// The manifests of the authorization test. The three namespaces are the files
// directly under authzDir; the RBAC and every collector have a directory of
// their own.
const (
	authzDir = "testdata/e2e/authorization"
	// rbacDir holds the ClusterRole the access check asks about and the one
	// RoleBinding that grants it.
	rbacDir = "rbac"
	// The namespaces of the test: the one the collectors run in, and the two
	// destinations the access check asks Kubernetes RBAC about. The test ID
	// ends every name, so that two runs never share a namespace.
	authzNamespacePrefix = "k8sauth-authz-"
	teamANamespacePrefix = "k8sauth-team-a-"
	// senderAllowed is the sender whose service account has the RoleBinding in
	// the team-a namespace; senderDenied is the one that has no RoleBinding at
	// all. The value names the sender's objects (sender-allowed) and is what
	// its pipelines stamp as e2e.sender.
	senderAllowed = "allowed"
	senderDenied  = "denied"
	// senderTemplateValue is the template value that turns the one sender
	// directory into the manifests of one of the two senders.
	senderTemplateValue = "Sender"
)

// What the error of a denied export holds: the code or the HTTP status of the
// case, and the extension's fixed text for a request its access check did not
// allow. Matching both is what keeps a TLS or a DNS fault from passing as a
// denial, and it keeps a denial apart from a token the gateway did not accept.
//
// Over HTTP the status is 401 rather than 403, because the collector's HTTP
// server maps every error an authenticator returns that way (core PR 16518 is
// still open). This is the one expectation of these tests that the fix changes:
// an access denial then answers 403.
const (
	deniedGRPC = "code = PermissionDenied desc = access denied"
	deniedHTTP = "HTTP Status Code 401, Message=access denied"
)

// TestE2EAuthorization checks the access check of the gateway, with a
// destination that is the same for every request and with a destination the
// sender names in a header. Two senders present a good token each; only the
// service account of the one named allowed may write to the team-a namespace,
// which is both the fixed destination of the gateway and the destination of the
// tenant-a cases.
//
// The phases are those of TestE2EAuthentication, without its special steps:
//
//  1. every accepted case arrived, with the identity of its sender and the
//     destination its access check allowed;
//  2. every denied case has its drop line with the expected error;
//  3. last, nothing of a denied case is at the sink and no accepted case of
//     either sender has a drop line. By then every accepted case of that sender
//     has arrived, so it has been sending the whole time.
func TestE2EAuthorization(t *testing.T) {
	e := newEnv(t)
	sink := startSink(t)

	namespace := authzNamespacePrefix + e.testID
	teamA := teamANamespacePrefix + e.testID
	caPEM, certPEM, keyPEM := newServerCert(t,
		gatewayName,
		gatewayName+"."+namespace,
		gatewayName+"."+namespace+".svc",
		gatewayName+"."+namespace+".svc.cluster.local",
	)

	// The namespaces come first, because everything else lives in one of them,
	// and the RBAC before the collectors: a sender that is already sending when
	// its RoleBinding appears would be denied until the gateway's cache of the
	// denial has expired.
	e.createFromDir(t, authzDir, nil)
	e.createFromDir(t, filepath.Join(authzDir, rbacDir), nil)

	e.createCollector(t, filepath.Join(authzDir, gatewayName), map[string]string{
		"ServerCert": base64.StdEncoding.EncodeToString(certPEM),
		"ServerKey":  base64.StdEncoding.EncodeToString(keyPEM),
	})

	// One directory, created twice: every object of a sender carries the sender
	// in its name, its labels and its selectors, so the two do not collide.
	caCert := base64.StdEncoding.EncodeToString(caPEM)
	for _, name := range []string{senderAllowed, senderDenied} {
		e.createCollector(t, filepath.Join(authzDir, senderName), map[string]string{
			senderTemplateValue: name,
			"CACert":            caCert,
		})
	}

	allowed, denied := authzSenderRef(e.testID, senderAllowed), authzSenderRef(e.testID, senderDenied)
	allowedPod := e.senderPod(t, namespace, allowed.selector)
	deniedPod := e.senderPod(t, namespace, denied.selector)
	allowedAccount := e.serviceAccount(t, namespace, authzSenderName(senderAllowed))
	deniedAccount := e.serviceAccount(t, namespace, authzSenderName(senderDenied))

	// The cases of the sender that may write to the team-a namespace. The fixed
	// access check asks about that namespace, so it answers "may this sender use
	// this gateway"; the tenant check asks about the namespace the sender named
	// in the x-tenant header.
	//
	// auth.authorized.namespace carries only a destination that was named in a
	// header: it has the team-a namespace for the tenant-a cases, and no value
	// for the fixed cases and for the case that is only authenticated.
	acceptedByAllowed := []acceptedCase{
		{"fixed_grpc", "otlp/fixed", allowedAccount, allowedPod, ""},
		{"fixed_http", "otlphttp/fixed", allowedAccount, allowedPod, ""},
		{"tenant_a_grpc", "otlp/tenant-a", allowedAccount, allowedPod, teamA},
		{"tenant_a_http", "otlphttp/tenant-a", allowedAccount, allowedPod, teamA},
		{"authn_only_grpc", "otlp/authn-only", allowedAccount, allowedPod, ""},
	}
	// Nobody may write to the team-b namespace, not even the sender that may
	// write to team-a.
	rejectedForAllowed := []rejectedCase{
		{"tenant_b_grpc", "otlp/tenant-b", deniedGRPC},
		{"tenant_b_http", "otlphttp/tenant-b", deniedHTTP},
	}

	// The sender with no RoleBinding gets through on the receiver that only
	// authenticates: its token is good, and only the access check says no.
	acceptedByDenied := []acceptedCase{
		{"authn_only_grpc", "otlp/authn-only", deniedAccount, deniedPod, ""},
	}
	rejectedForDenied := []rejectedCase{
		{"fixed_grpc", "otlp/fixed", deniedGRPC},
		{"fixed_http", "otlphttp/fixed", deniedHTTP},
		{"tenant_a_grpc", "otlp/tenant-a", deniedGRPC},
		{"tenant_a_http", "otlphttp/tenant-a", deniedHTTP},
		{"tenant_b_grpc", "otlp/tenant-b", deniedGRPC},
		{"tenant_b_http", "otlphttp/tenant-b", deniedHTTP},
	}

	// Both senders of a phase share the deadline of that phase: they send side
	// by side, from the moment their pods start, so what one of them waited for
	// is time the other waited too.
	t.Run("accepted", func(t *testing.T) {
		deadline := time.Now().Add(arriveTimeout)
		t.Run(senderAllowed, func(t *testing.T) {
			runAccepted(t, sink, allowed, acceptedByAllowed, until(deadline))
		})
		t.Run(senderDenied, func(t *testing.T) {
			runAccepted(t, sink, denied, acceptedByDenied, until(deadline))
		})
	})

	// The phase is named as in TestE2EAuthentication, rather than "denied",
	// which would read as the name of the sender one level below it.
	t.Run("rejected", func(t *testing.T) {
		deadline := time.Now().Add(rejectTimeout)
		t.Run(senderAllowed, func(t *testing.T) {
			runRejected(t, e, namespace, allowed, rejectedForAllowed, until(deadline))
		})
		t.Run(senderDenied, func(t *testing.T) {
			runRejected(t, e, namespace, denied, rejectedForDenied, until(deadline))
		})
	})

	t.Run("nothing_arrived", func(t *testing.T) {
		// No case of this test is rejected on purpose after it was accepted, so
		// no exporter of either sender may have a drop line.
		t.Run(senderAllowed, func(t *testing.T) {
			runNothingArrived(t, e, sink, namespace, allowed, acceptedByAllowed, rejectedForAllowed)
		})
		t.Run(senderDenied, func(t *testing.T) {
			runNothingArrived(t, e, sink, namespace, denied, acceptedByDenied, rejectedForDenied)
		})
	})
}

// authzSenderName is the name the objects of one sender of the authorization
// test carry.
func authzSenderName(name string) string {
	return senderName + "-" + name
}

// authzSenderRef names one sender of the authorization test run testID: its
// objects are named sender-<name> and its pipelines stamp <name> as e2e.sender.
func authzSenderRef(testID, name string) senderRef {
	return newSenderRef(testID, authzSenderName(name), name)
}

// senderRef names one sender Deployment of a test in the ways a check needs it:
// the label selector that finds its pod, whose log holds the drop lines of its
// exporters, and the value its pipelines stamp as e2e.sender together with the
// test ID of the run, by which its data is found at the sink. A test with two
// senders keeps them apart by the selector and the stamp; the test ID keeps the
// data of this run apart from the data of another one.
type senderRef struct {
	selector string
	stamp    string
	testID   string
}

// newSenderRef names the sender of the run testID whose objects carry the
// instance label instance and whose pipelines stamp stamp as e2e.sender.
func newSenderRef(testID, instance, stamp string) senderRef {
	return senderRef{selector: instanceLabel + "=" + instance, stamp: stamp, testID: testID}
}

// acceptedCase is one case a gateway has to let through.
type acceptedCase struct {
	name       string
	exporterID string
	// account and pod are what the identity the gateway reports is compared
	// with: the service account whose token the exporter presents and the pod
	// that token is bound to.
	account *corev1.ServiceAccount
	pod     *corev1.Pod
	// wantNamespace is the destination the access check allowed. It is empty
	// when the gateway runs no access check, and when the destination was not
	// named in a request header: auth.authorized.namespace is then absent.
	wantNamespace string
}

// rejectedCase is one case a gateway has to reject.
type rejectedCase struct {
	name       string
	exporterID string
	// wantError is what the error of the sender's drop line must hold: the code
	// or the HTTP status of the case, and the extension's fixed text.
	wantError string
}

// runAccepted runs one subtest per accepted case: the data of the case has to
// reach the sink of the test, and every resource it arrives with has to carry
// the identity of the token its exporter presented and the destination the
// access check allowed.
//
// The timeout is the one of the phase, not of a case: the cases share one
// deadline.
func runAccepted(t *testing.T, sink *consumertest.TracesSink, sender senderRef,
	cases []acceptedCase, timeout time.Duration,
) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, resource := range requireArrived(t, sink, sender, c.exporterID, until(deadline)) {
				assertIdentity(t, resource, c.account, c.pod)
				assertAuthorizedNamespace(t, resource, c.wantNamespace)
			}
		})
	}
}

// runRejected runs one subtest per rejected case, each waiting for the drop line
// of its exporter in the log of the sender. The timeout is the one of the phase:
// the cases share one deadline.
func runRejected(t *testing.T, e *env, namespace string, sender senderRef,
	cases []rejectedCase, timeout time.Duration,
) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			requireRejected(t, e, namespace, sender, c.exporterID, c.wantError, until(deadline))
		})
	}
}

// until is what one case of a phase may still wait: the rest of the phase's
// deadline, and at least a few polls, so that a case whose deadline has passed
// still gets a look at the sink or at the log.
func until(deadline time.Time) time.Duration {
	return max(time.Until(deadline), 5*pollInterval)
}

// runNothingArrived is the last phase of a test. It fails when data of a
// rejected case is at the sink of the test, and when the sender gave data of an
// accepted case up at any point of the run, which is how a good token that was
// rejected now and then shows up. The exporters in dropsAllowed are left out of
// that second check: the holder of the authentication test is rejected on
// purpose, once its pod is gone.
//
// Both checks pass on a sender that never sent anything, so the phase first
// waits for the data of the first accepted case. That wait is over at once in a
// full run, where the accepted phase has seen the data already; it is what
// gives the phase its meaning when it runs alone, under a subtest filter.
func runNothingArrived(t *testing.T, e *env, sink *consumertest.TracesSink, namespace string,
	sender senderRef, accepted []acceptedCase, rejected []rejectedCase, dropsAllowed ...string,
) {
	t.Helper()

	require.NotEmptyf(t, accepted, "sender %s has no accepted case to compare its rejected cases with",
		sender.stamp)
	first := accepted[0].exporterID
	start := time.Now()
	requireArrived(t, sink, sender, first, priorArriveTimeout)
	t.Logf("the data of the accepted case %s of sender %s was at the sink after %s, "+
		"so that sender has been sending", first, sender.stamp, time.Since(start).Round(time.Millisecond))

	log, err := e.collectorLog(t.Context(), namespace, sender.selector)
	require.NoErrorf(t, err, "failed to read the log of sender %s", sender.stamp)

	for _, c := range accepted {
		if slices.Contains(dropsAllowed, c.exporterID) {
			continue
		}
		t.Run("no_drop_"+c.name, func(t *testing.T) {
			require.Falsef(t, dropped(log, c.exporterID),
				"the gateway rejected the data of the accepted case %s of sender %s at least once: %q",
				c.exporterID, sender.stamp, dropErrors(log, c.exporterID))
		})
	}

	for _, c := range rejected {
		t.Run(c.name, func(t *testing.T) {
			require.Zerof(t, len(caseResources(sink, sender.testID, sender.stamp, c.exporterID)),
				"data of the rejected case %s of sender %s arrived at the sink of the test",
				c.exporterID, sender.stamp)
		})
	}
}

// assertAuthorizedNamespace compares the destination the access check allowed
// with want. An empty want means the attribute has to be absent, which is what
// a gateway reports that ran no access check for the request, and one whose
// check used a destination that the sender did not name in a header.
func assertAuthorizedNamespace(t *testing.T, resource pcommon.Resource, want string) {
	t.Helper()

	key := authPrefix + attrAuthorizedNamespace
	if want == "" {
		assert.NotContainsf(t, resource.Attributes().AsRaw(), key,
			"the gateway reported %s although no access check of this request named a destination", key)

		return
	}

	assert.Equalf(t, want, identityAttribute(t, resource, attrAuthorizedNamespace),
		"the gateway reported another %s than the destination the sender asked for", key)
}

// requireArrived waits until the data of one case of a sender is at the sink and
// returns the resources it arrived with.
func requireArrived(t *testing.T, sink *consumertest.TracesSink,
	sender senderRef, exporterID string, timeout time.Duration,
) []pcommon.Resource {
	t.Helper()

	var resources []pcommon.Resource
	require.EventuallyWithTf(t, func(ct *assert.CollectT) {
		resources = caseResources(sink, sender.testID, sender.stamp, exporterID)
		assert.NotEmpty(ct, resources)
	}, timeout, pollInterval,
		"no data of %s of sender %s arrived at the sink of the test", exporterID, sender.stamp)

	return resources
}

// requireRejected waits until a sender gave the data of one case up with an
// error that holds wantError.
func requireRejected(t *testing.T, e *env, namespace string, sender senderRef,
	exporterID, wantError string, timeout time.Duration,
) {
	t.Helper()

	require.EventuallyWithTf(t, func(ct *assert.CollectT) {
		log, err := e.collectorLog(t.Context(), namespace, sender.selector)
		if !assert.NoError(ct, err) {
			return
		}
		if !assert.Truef(ct, dropped(log, exporterID),
			"the log of sender %s holds no %q line of exporter %s",
			sender.stamp, dropMessage, exporterID) {
			return
		}
		// Matching the error, not only the drop, is what keeps a TLS or a DNS
		// fault from passing as a rejection.
		assert.Truef(ct, droppedWith(log, exporterID, wantError),
			"exporter %s gave data up with %q instead of an error holding %q",
			exporterID, dropErrors(log, exporterID), wantError)
	}, timeout, pollInterval, "the gateway did not reject the data of %s", exporterID)
}
