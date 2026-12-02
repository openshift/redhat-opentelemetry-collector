// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package k8sauthextension

import (
	"context"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	xk8stest "github.com/open-telemetry/opentelemetry-collector-contrib/pkg/xk8stest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/receiver/otlpreceiver"
	"go.opentelemetry.io/collector/receiver/receivertest"
	utilnet "k8s.io/apimachinery/pkg/util/net"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// What the tests use by default. The paths and image names are contrib's, so
// that the manifests and the run need no change at donation.
const (
	// defaultKubeConfig is the kubeconfig contrib's e2e workflow writes. The
	// plain KUBECONFIG variable is not read on purpose: these tests create
	// cluster-wide RBAC and must not land on a real cluster by accident.
	defaultKubeConfig = "/tmp/kube-config-otelcol-e2e-testing"
	// defaultImage is the collector image contrib's e2e workflow loads into
	// the cluster. Here it is the image of the product under test.
	defaultImage = "otelcontribcol:latest"
	// telemetrygenImage is pinned to the release of the collector the tests
	// run with, rather than to a moving tag.
	telemetrygenImage = "ghcr.io/open-telemetry/opentelemetry-collector-contrib/telemetrygen:v0.163.0"
	// sinkEndpoint is where the test listens for what a gateway accepted. The
	// address is the one a pod of the cluster can reach.
	sinkEndpoint = "0.0.0.0:4317"
)

// The variables that point the tests at a cluster and an image.
const (
	kubeConfigVar = "K8SAUTH_E2E_KUBECONFIG"
	imageVar      = "K8SAUTH_E2E_IMAGE"
	hostVar       = "K8SAUTH_E2E_HOST"
)

// What the collectors stamp on the data, so that the test can tell at its sink
// which exporter of which sender of which run got through.
const (
	// caseAttr carries the exporter of the sender, for example otlp/default.
	caseAttr = "e2e.case"
	// senderAttr carries the sender the data came from.
	senderAttr = "e2e.sender"
	// testAttr carries the test ID of the run, and the gateway rather than the
	// sender stamps it. The collectors of a run that was cut short keep
	// running, and its gateway keeps sending to the port the next run listens
	// on; the case and the sender are the same names in every run, so this is
	// what keeps a check from reading the data of another run.
	testAttr = "e2e.test"
)

// The names the manifests use. Every object inside the namespace of a test has
// a fixed name; a cluster-wide object carries the test ID in its name.
const (
	gatewayName = "gateway"
	// senderName names the sender of a test and its manifest directory. A test
	// with two senders names each of them sender-<sender>.
	senderName = "sender"
	// collectorContainer is the collector of a pod. A sender pod has a second
	// container, so a log is always asked for by container name.
	collectorContainer = "opentelemetry-collector"
	// instanceLabel tells the collectors of a namespace apart.
	instanceLabel = "app.kubernetes.io/instance"
	// partOfLabel is on every object the tests create, so that a leftover of a
	// run that was cut short can be found and removed.
	partOfLabel = "app.kubernetes.io/part-of"
	partOfValue = "k8sauth-e2e"
)

// env is one test run: the cluster it runs on, the image under test and the
// test ID that keeps its objects apart from those of another run.
type env struct {
	testID    string
	client    *xk8stest.K8sClient
	clientset kubernetes.Interface
	image     string
	host      string
}

// newEnv reads the settings of the run and builds the clients it needs.
func newEnv(t *testing.T) *env {
	kubeConfig := envOr(kubeConfigVar, defaultKubeConfig)

	client, err := xk8stest.NewK8sClient(kubeConfig)
	require.NoErrorf(t, err, "failed to build the Kubernetes client from %s", kubeConfig)

	// xk8stest.K8sClient keeps its REST configuration to itself, so the typed
	// client gets one of its own, from the same kubeconfig. Both end up with
	// the transport client-go caches per TLS configuration, so closing the idle
	// connections of this one leaves no connection, and no goroutine, of either
	// behind. requireSharedTransport is what makes that claim a check rather
	// than an assumption.
	restConfig, err := clientcmd.BuildConfigFromFlags("", kubeConfig)
	require.NoErrorf(t, err, "failed to load the REST configuration from %s", kubeConfig)
	httpClient, err := rest.HTTPClientFor(restConfig)
	require.NoError(t, err, "failed to build the HTTP client of the typed Kubernetes client")
	clientset, err := kubernetes.NewForConfigAndClient(restConfig, httpClient)
	require.NoError(t, err, "failed to build the typed Kubernetes client")
	requireSharedTransport(t, client, httpClient.Transport)
	t.Cleanup(func() { utilnet.CloseIdleConnectionsFor(httpClient.Transport) })

	host := os.Getenv(hostVar)
	if host == "" {
		host = xk8stest.HostEndpoint(t)
	}

	return &env{
		testID:    uuid.NewString()[:8],
		client:    client,
		clientset: clientset,
		image:     envOr(imageVar, defaultImage),
		host:      host,
	}
}

// requireSharedTransport fails the test when the typed client of the test and
// the clients of xk8stest do not hold their connections in one and the same
// transport, which is what lets one call close the idle connections of all of
// them.
//
// k8s.io/client-go/transport hands out one transport per TLS configuration
// from a cache of its own. Its key is the TLS material, the server name, the
// protocols, the compression flag and the dial and certificate callbacks
// (client-go v0.37.1, transport/cache.go); the rest of a REST configuration,
// and the kind of client, are not in it. Clients built from one kubeconfig the
// same way therefore share one transport, each behind wrappers of its own, and
// the check compares the transport under those wrappers. Of the clients of
// xk8stest only the discovery client can be reached from here; its dynamic
// client comes from the same configuration in the same constructor, so it keys
// to the same transport.
//
// When this fails, the connections of the other client are not being closed,
// and the goroutine leak check of the package's TestMain reports the read and
// write loops net/http left behind. Closing the idle connections of both
// transports here is then the fix.
func requireSharedTransport(t *testing.T, client *xk8stest.K8sClient, own http.RoundTripper) {
	restClient, ok := client.DiscoveryClient.RESTClient().(*rest.RESTClient)
	require.Truef(t, ok, "the discovery client of xk8stest is no %T, so its transport cannot be checked",
		&rest.RESTClient{})

	ours, theirs := baseTransport(own), baseTransport(restClient.Client.Transport)
	if ours == nil && theirs == nil {
		// Both clients were given http.DefaultClient, which is one object too.
		return
	}
	// The pointers are compared by hand: require.Same prints both transports
	// in full, which buries the message.
	require.Truef(t, ours == theirs,
		"the typed client of the test and the discovery client of xk8stest do not share a transport "+
			"(%T %p and %T %p), so closing the idle connections of one leaves the connections of the "+
			"other open", ours, ours, theirs, theirs)
}

// baseTransport unwraps the round trippers client-go puts around the transport
// that holds the connections.
func baseTransport(rt http.RoundTripper) http.RoundTripper {
	for {
		wrapper, ok := rt.(utilnet.RoundTripperWrapper)
		if !ok {
			return rt
		}
		rt = wrapper.WrappedRoundTripper()
	}
}

// envOr returns the value of a variable, or fallback when it is not set.
func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}

	return fallback
}

// sinkProbeTimeout bounds the dial that checks whether the port of the sink is
// already taken.
const sinkProbeTimeout = 500 * time.Millisecond

// requireFreeSinkPort fails the test when something on this machine already
// listens on the port of the sink.
//
// A bind error is not enough to catch that. A listen on the IPv4 wildcard
// 0.0.0.0 becomes a listen on the dual-stack wildcard [::], which coexists
// with a listener that holds the IPv4 wildcard alone: the sink then starts
// without an error, while the other listener keeps receiving the IPv4
// connections of the gateway, and the test waits forever for data that is
// delivered elsewhere. The dial finds a listener either way, and the listen
// address stays sinkEndpoint, so a cluster that reaches this machine over IPv6
// is unaffected.
func requireFreeSinkPort(t *testing.T) {
	_, port, err := net.SplitHostPort(sinkEndpoint)
	require.NoErrorf(t, err, "failed to read the port of %s", sinkEndpoint)

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), sinkProbeTimeout)
	if err != nil {
		// Nothing answers on the port, which is what the test needs.
		return
	}
	assert.NoError(t, conn.Close(), "failed to close the connection that probed the port of the sink")

	require.FailNowf(t, "the port of the sink is taken",
		"something on this machine already listens on port %s: it would receive what the gateway accepted, "+
			"instead of the sink of the test on %s", port, sinkEndpoint)
}

// startSink starts an OTLP receiver on sinkEndpoint that collects what a
// gateway accepted and exported, and shuts it down at the end of the test.
func startSink(t *testing.T) *consumertest.TracesSink {
	requireFreeSinkPort(t)

	factory := otlpreceiver.NewFactory()
	cfg := factory.CreateDefaultConfig().(*otlpreceiver.Config)
	// The default configuration has the protocols as defaults rather than as
	// values, so nothing is served until one is asked for. Only gRPC is.
	cfg.Protocols.GRPC.GetOrInsertDefault().NetAddr.Endpoint = sinkEndpoint

	sink := new(consumertest.TracesSink)
	receiver, err := factory.CreateTraces(context.Background(),
		receivertest.NewNopSettings(factory.Type()), cfg, sink)
	require.NoError(t, err, "failed to create the OTLP receiver of the test")
	require.NoErrorf(t, receiver.Start(context.Background(), componenttest.NewNopHost()),
		"failed to start the OTLP receiver of the test on %s", sinkEndpoint)
	t.Cleanup(func() {
		assert.NoError(t, receiver.Shutdown(context.Background()),
			"failed to shut the OTLP receiver of the test down")
	})

	return sink
}
