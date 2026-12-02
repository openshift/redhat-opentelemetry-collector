// SPDX-License-Identifier: Apache-2.0

package k8sauthextension // import "github.com/openshift/redhat-opentelemetry-collector/extension/k8sauthextension"

import (
	"fmt"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// newKubeClient builds the Kubernetes client the extension reviews tokens with.
// It needs a cluster, so the tests inject a client instead.
func newKubeClient(cfg *Config) (kubernetes.Interface, error) {
	restCfg, err := newRESTConfig(cfg)
	if err != nil {
		return nil, err
	}

	return kubernetes.NewForConfig(restCfg)
}

// newRESTConfig builds the configuration of that client: how it reaches the
// API server, and which limits it keeps itself.
func newRESTConfig(cfg *Config) (*rest.Config, error) {
	var (
		restCfg *rest.Config
		err     error
	)

	switch cfg.AuthType {
	case AuthTypeServiceAccount:
		restCfg, err = rest.InClusterConfig()
	case AuthTypeKubeConfig:
		restCfg, err = clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
			clientcmd.NewDefaultClientConfigLoadingRules(),
			&clientcmd.ConfigOverrides{},
		).ClientConfig()
	default:
		return nil, fmt.Errorf("unknown auth_type %q", cfg.AuthType)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot build the Kubernetes client configuration: %w", err)
	}

	// The client of client-go limits itself to 5 requests a second by default
	// and makes every request over that wait for a token, which would hold
	// requests in the receiver instead of rejecting them. The extension limits
	// the reviews it starts itself, and rejects what is over the limit, so the
	// limiter of the client is turned off: a negative QPS leaves the client
	// without one, and no RateLimiter is set, which would override QPS.
	restCfg.QPS = -1

	return restCfg, nil
}
