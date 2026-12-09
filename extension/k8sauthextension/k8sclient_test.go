// SPDX-License-Identifier: Apache-2.0

package k8sauthextension

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// testKubeconfig writes a kubeconfig of a cluster that is never reached and
// returns its path. Building a client needs no connection, so nothing in these
// tests talks to a cluster.
func testKubeconfig(t *testing.T) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(path, []byte(`apiVersion: v1
kind: Config
current-context: test
clusters:
  - name: test
    cluster:
      server: https://127.0.0.1:6443
contexts:
  - name: test
    context:
      cluster: test
      user: test
users:
  - name: test
    user:
      token: not-a-real-token
`), 0o600))

	return path
}

// kubeConfigConfig returns the configuration of an extension that reaches the
// API server with the kubeconfig of testKubeconfig.
//
// It sets KUBECONFIG, which the loading rules of client-go read, so a test
// that calls it does not call t.Parallel: the environment of the process is
// shared between the tests of a package.
func kubeConfigConfig(t *testing.T) *Config {
	t.Helper()

	t.Setenv("KUBECONFIG", testKubeconfig(t))

	cfg := baseConfig()
	cfg.AuthType = AuthTypeKubeConfig

	return cfg
}

// TestNewRESTConfigTurnsTheClientLimiterOff pins that the client of client-go
// limits nothing by itself.
//
// Its default is 5 requests a second, and a request over that waits for a
// token of its limiter, which would hold requests inside the receiver instead
// of rejecting them: the extension limits the reviews it starts and rejects
// what is over its own limit. A negative QPS leaves the client without a
// limiter, and a limiter set on the configuration would override QPS, so
// neither may be set.
func TestNewRESTConfigTurnsTheClientLimiterOff(t *testing.T) {
	// t.Setenv: this test does not run in parallel with the others.
	cfg := kubeConfigConfig(t)

	restCfg, err := newRESTConfig(cfg)
	require.NoError(t, err)
	require.Equal(t, float32(-1), restCfg.QPS, "a negative QPS leaves the client without a limiter")
	require.Nil(t, restCfg.RateLimiter, "a limiter of the configuration would override QPS")

	// What the client built from it does is what counts: neither of the two
	// APIs the extension calls has a limiter of its own.
	kubeClient, err := newKubeClient(cfg)
	require.NoError(t, err)
	require.Nil(t, kubeClient.AuthenticationV1().RESTClient().GetRateLimiter(),
		"the token reviews of the client are not limited by it")
	require.Nil(t, kubeClient.AuthorizationV1().RESTClient().GetRateLimiter(),
		"and neither are its access reviews")
}

// TestNewRESTConfigUnknownAuthType pins that an auth type the extension does
// not know builds no client. Validate refuses such a configuration, so this is
// the defence of a later change that adds one.
func TestNewRESTConfigUnknownAuthType(t *testing.T) {
	t.Parallel()

	cfg := baseConfig()
	cfg.AuthType = "tls"

	_, err := newRESTConfig(cfg)
	require.ErrorContains(t, err, `unknown auth_type "tls"`)
}
