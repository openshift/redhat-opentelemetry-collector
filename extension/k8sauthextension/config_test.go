// SPDX-License-Identifier: Apache-2.0

package k8sauthextension

import (
	"math"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/confmap/confmaptest"
)

// baseConfig returns the configuration an operator who sets nothing but the
// required keys gets. The tests change the keys they are about, so that a new
// default does not have to be written out in every one of them.
func baseConfig() *Config {
	return createDefaultConfig().(*Config)
}

// audienceConfig returns the default configuration with audiences.
func audienceConfig(audiences ...string) *Config {
	cfg := baseConfig()
	cfg.Audiences = audiences

	return cfg
}

// configWith returns the default configuration with change applied, which is
// how the tests of a single bound are written.
func configWith(change func(*Config)) *Config {
	cfg := baseConfig()
	change(cfg)

	return cfg
}

func TestConfigValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		cfg      *Config
		errorMsg string
	}{
		{
			name: "defaults",
			cfg:  baseConfig(),
		},
		{
			name: "kubeconfig with audiences",
			cfg: configWith(func(cfg *Config) {
				cfg.AuthType = AuthTypeKubeConfig
				cfg.Audiences = []string{"otel-gateway"}
			}),
		},
		{
			name:     "unknown auth type",
			cfg:      configWith(func(cfg *Config) { cfg.AuthType = "tls" }),
			errorMsg: `unknown auth_type "tls"`,
		},
		{
			name:     "empty auth type",
			cfg:      configWith(func(cfg *Config) { cfg.AuthType = "" }),
			errorMsg: `unknown auth_type ""`,
		},
		{
			name:     "empty audience",
			cfg:      audienceConfig(""),
			errorMsg: "audiences",
		},
		{
			name:     "empty audience among others",
			cfg:      audienceConfig("otel-gateway", ""),
			errorMsg: "audiences",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := tt.cfg.Validate()
			if tt.errorMsg == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.errorMsg)
		})
	}
}

// authzConfig returns a configuration with an authorization block built from
// the given resource attributes.
func authzConfig(attributes ResourceAttributesConfig) *Config {
	return configWith(func(cfg *Config) {
		cfg.Authorization = configoptional.Some(AuthorizationConfig{
			ResourceAttributes: attributes,
		})
	})
}

// TestConfigValidateCacheAndLimits pins the defaults of the cache and of the
// API call limits, and the bound of every one of their keys.
func TestConfigValidateCacheAndLimits(t *testing.T) {
	t.Parallel()

	t.Run("defaults", func(t *testing.T) {
		t.Parallel()

		cfg := baseConfig()
		require.Equal(t, CacheConfig{
			TTL:        30 * time.Second,
			FailureTTL: 10 * time.Second,
			MaxEntries: 10000,
		}, cfg.Cache)
		require.Equal(t, LimitsConfig{
			ReviewsPerSecond: 50,
			Burst:            100,
			ReviewTimeout:    5 * time.Second,
		}, cfg.Limits)
		require.NoError(t, cfg.Validate())
	})

	tests := []struct {
		name     string
		cfg      *Config
		errorMsg string
	}{
		{
			name: "caching turned off",
			cfg: configWith(func(cfg *Config) {
				cfg.Cache.TTL = 0
				cfg.Cache.FailureTTL = 0
			}),
		},
		{
			name:     "negative ttl",
			cfg:      configWith(func(cfg *Config) { cfg.Cache.TTL = -time.Second }),
			errorMsg: "cache: ttl must not be negative",
		},
		{
			name:     "negative failure_ttl",
			cfg:      configWith(func(cfg *Config) { cfg.Cache.FailureTTL = -time.Second }),
			errorMsg: "cache: failure_ttl must not be negative",
		},
		{
			name:     "no room in the cache",
			cfg:      configWith(func(cfg *Config) { cfg.Cache.MaxEntries = 0 }),
			errorMsg: "cache: max_entries must be at least 1",
		},
		{
			name:     "negative max_entries",
			cfg:      configWith(func(cfg *Config) { cfg.Cache.MaxEntries = -1 }),
			errorMsg: "cache: max_entries must be at least 1",
		},
		{
			name: "one entry and one review per second",
			cfg: configWith(func(cfg *Config) {
				cfg.Cache.MaxEntries = 1
				cfg.Limits.ReviewsPerSecond = 1
				cfg.Limits.Burst = 1
			}),
		},
		{
			name:     "no reviews per second",
			cfg:      configWith(func(cfg *Config) { cfg.Limits.ReviewsPerSecond = 0 }),
			errorMsg: "limits: reviews_per_second must be a finite number greater than 0",
		},
		{
			name:     "negative reviews per second",
			cfg:      configWith(func(cfg *Config) { cfg.Limits.ReviewsPerSecond = -1 }),
			errorMsg: "limits: reviews_per_second must be a finite number greater than 0",
		},
		{
			// Neither a rate of NaN nor an infinite one is a rate the limiter
			// keeps: both would let every review through, so both are refused
			// like a rate of zero.
			name:     "reviews per second that is not a number",
			cfg:      configWith(func(cfg *Config) { cfg.Limits.ReviewsPerSecond = math.NaN() }),
			errorMsg: "limits: reviews_per_second must be a finite number greater than 0",
		},
		{
			name:     "an infinite number of reviews per second",
			cfg:      configWith(func(cfg *Config) { cfg.Limits.ReviewsPerSecond = math.Inf(1) }),
			errorMsg: "limits: reviews_per_second must be a finite number greater than 0",
		},
		{
			name:     "no burst",
			cfg:      configWith(func(cfg *Config) { cfg.Limits.Burst = 0 }),
			errorMsg: "limits: burst must be at least 1",
		},
		{
			name:     "negative burst",
			cfg:      configWith(func(cfg *Config) { cfg.Limits.Burst = -1 }),
			errorMsg: "limits: burst must be at least 1",
		},
		{
			name:     "no review timeout",
			cfg:      configWith(func(cfg *Config) { cfg.Limits.ReviewTimeout = 0 }),
			errorMsg: "limits: review_timeout must be greater than 0",
		},
		{
			name:     "negative review timeout",
			cfg:      configWith(func(cfg *Config) { cfg.Limits.ReviewTimeout = -time.Second }),
			errorMsg: "limits: review_timeout must be greater than 0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := tt.cfg.Validate()
			if tt.errorMsg == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.errorMsg)
		})
	}
}

func TestConfigValidateAuthorization(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		cfg      *Config
		errorMsg string
	}{
		{
			name: "resource and verb only",
			cfg:  authzConfig(ResourceAttributesConfig{Resource: "traces", Verb: "create"}),
		},
		{
			name: "group, fixed namespace and fixed name",
			cfg: authzConfig(ResourceAttributesConfig{
				Group:     "telemetry.opentelemetry.io",
				Resource:  "traces",
				Verb:      "create",
				Namespace: "team-a",
				Name:      "gateway",
			}),
		},
		{
			name: "both destinations from a header",
			cfg: authzConfig(ResourceAttributesConfig{
				Resource:            "traces",
				Verb:                "create",
				NamespaceFromHeader: "X-Tenant",
				NameFromHeader:      "x-stream",
			}),
		},
		{
			name:     "empty block",
			cfg:      authzConfig(ResourceAttributesConfig{}),
			errorMsg: "resource must not be empty",
		},
		{
			name:     "resource missing",
			cfg:      authzConfig(ResourceAttributesConfig{Verb: "create"}),
			errorMsg: "resource must not be empty",
		},
		{
			name:     "verb missing",
			cfg:      authzConfig(ResourceAttributesConfig{Resource: "traces"}),
			errorMsg: "verb must not be empty",
		},
		{
			name: "fixed namespace and namespace from a header",
			cfg: authzConfig(ResourceAttributesConfig{
				Resource:            "traces",
				Verb:                "create",
				Namespace:           "team-a",
				NamespaceFromHeader: "x-tenant",
			}),
			errorMsg: "namespace and namespace_from_header must not both be set",
		},
		{
			name: "fixed name and name from a header",
			cfg: authzConfig(ResourceAttributesConfig{
				Resource:       "traces",
				Verb:           "create",
				Name:           "gateway",
				NameFromHeader: "x-stream",
			}),
			errorMsg: "name and name_from_header must not both be set",
		},
		{
			name: "namespace from the authorization header",
			cfg: authzConfig(ResourceAttributesConfig{
				Resource:            "traces",
				Verb:                "create",
				NamespaceFromHeader: "Authorization",
			}),
			errorMsg: `namespace_from_header must not be "authorization"`,
		},
		{
			name: "name from the authorization header",
			cfg: authzConfig(ResourceAttributesConfig{
				Resource:       "traces",
				Verb:           "create",
				NameFromHeader: "AUTHORIZATION",
			}),
			errorMsg: `name_from_header must not be "authorization"`,
		},
		{
			name: "the same header for both destinations",
			cfg: authzConfig(ResourceAttributesConfig{
				Resource:            "traces",
				Verb:                "create",
				NamespaceFromHeader: "x-tenant",
				NameFromHeader:      "X-Tenant",
			}),
			errorMsg: `name_from_header must differ from namespace_from_header "x-tenant"`,
		},
		{
			name: "header name with a space",
			cfg: authzConfig(ResourceAttributesConfig{
				Resource:            "traces",
				Verb:                "create",
				NamespaceFromHeader: "x tenant",
			}),
			errorMsg: `namespace_from_header "x tenant" is not a valid header name`,
		},
		{
			name: "header name with a control character",
			cfg: authzConfig(ResourceAttributesConfig{
				Resource:       "traces",
				Verb:           "create",
				NameFromHeader: "x-stream\n",
			}),
			errorMsg: `name_from_header "x-stream\n" is not a valid header name`,
		},
		{
			name: "header name with a separator character",
			cfg: authzConfig(ResourceAttributesConfig{
				Resource:            "traces",
				Verb:                "create",
				NamespaceFromHeader: "x-tenant:1",
			}),
			errorMsg: `namespace_from_header "x-tenant:1" is not a valid header name`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := tt.cfg.Validate()
			if tt.errorMsg == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.errorMsg)
		})
	}
}

// TestConfigValidateReachesTheAuthorizationBlock checks the optional block the
// way the collector validates a loaded configuration.
func TestConfigValidateReachesTheAuthorizationBlock(t *testing.T) {
	t.Parallel()

	require.NoError(t, confmap.Validate(authzConfig(ResourceAttributesConfig{
		Resource: "traces",
		Verb:     "create",
	})))
	require.ErrorContains(t, confmap.Validate(authzConfig(ResourceAttributesConfig{})),
		"authorization::resource_attributes: resource must not be empty")
}

// TestLoadConfigAuthorizationAbsent pins what an authorization key without
// usable resource attributes means. An operator who comments out the lines
// under the key must not end up with a gateway that silently allows every
// authenticated sender.
func TestLoadConfigAuthorizationAbsent(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		conf map[string]any
		// unmarshalErr is the text the loading must fail with; when it is
		// empty, loading succeeds.
		unmarshalErr string
		// validateErr is the text Validate must fail with; when it is empty,
		// the configuration is valid.
		validateErr string
		hasValue    bool
	}{
		{name: "no key", conf: map[string]any{"auth_type": "serviceAccount"}},
		{
			name:         "null block",
			conf:         map[string]any{"auth_type": "serviceAccount", "authorization": nil},
			unmarshalErr: "authorization must not be empty",
		},
		{
			name:        "empty block",
			conf:        map[string]any{"auth_type": "serviceAccount", "authorization": map[string]any{}},
			hasValue:    true,
			validateErr: "resource must not be empty",
		},
		{
			name: "null resource attributes",
			conf: map[string]any{
				"auth_type":     "serviceAccount",
				"authorization": map[string]any{"resource_attributes": nil},
			},
			hasValue:    true,
			validateErr: "resource must not be empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := createDefaultConfig().(*Config)
			err := confmap.NewFromStringMap(tt.conf).Unmarshal(cfg)
			if tt.unmarshalErr != "" {
				require.ErrorContains(t, err, tt.unmarshalErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.hasValue, cfg.Authorization.HasValue())

			if tt.validateErr != "" {
				require.ErrorContains(t, cfg.Validate(), tt.validateErr)
				return
			}
			require.NoError(t, cfg.Validate())
		})
	}
}

// TestLoadConfigEmptyAuthorizationBlock loads an authorization key with nothing
// under it the way the collector loads a configuration file.
func TestLoadConfigEmptyAuthorizationBlock(t *testing.T) {
	t.Parallel()

	cm, err := confmaptest.LoadConf(filepath.Join("testdata", "config.yaml"))
	require.NoError(t, err)

	sub, err := cm.Sub(component.NewIDWithName(component.MustNewType("k8s_auth"), "authorization_empty").String())
	require.NoError(t, err)

	cfg := createDefaultConfig()
	require.ErrorContains(t, sub.Unmarshal(cfg), "authorization must not be empty")
}

// TestLoadConfigInfiniteRate loads a rate of .inf the way the collector loads a
// configuration file. YAML has a spelling for it, and the limiter would keep no
// rate at all, so the configuration must be refused.
func TestLoadConfigInfiniteRate(t *testing.T) {
	t.Parallel()

	cm, err := confmaptest.LoadConf(filepath.Join("testdata", "config.yaml"))
	require.NoError(t, err)

	sub, err := cm.Sub(component.NewIDWithName(component.MustNewType("k8s_auth"), "limits_infinite").String())
	require.NoError(t, err)

	cfg := createDefaultConfig()
	require.NoError(t, sub.Unmarshal(cfg))
	require.True(t, math.IsInf(cfg.(*Config).Limits.ReviewsPerSecond, 1),
		".inf is loaded as an infinite rate")
	require.ErrorContains(t, cfg.(*Config).Validate(),
		"limits: reviews_per_second must be a finite number greater than 0")
}

func TestLoadConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		id       component.ID
		expected *Config
	}{
		{
			id:       component.NewID(component.MustNewType("k8s_auth")),
			expected: baseConfig(),
		},
		{
			id: component.NewIDWithName(component.MustNewType("k8s_auth"), "audience"),
			expected: configWith(func(cfg *Config) {
				cfg.AuthType = AuthTypeKubeConfig
				cfg.Audiences = []string{"otel-gateway"}
			}),
		},
		{
			id: component.NewIDWithName(component.MustNewType("k8s_auth"), "cache"),
			expected: configWith(func(cfg *Config) {
				cfg.Cache = CacheConfig{
					TTL:        time.Minute,
					FailureTTL: 5 * time.Second,
					MaxEntries: 500,
				}
				cfg.Limits = LimitsConfig{
					ReviewsPerSecond: 20,
					Burst:            40,
					ReviewTimeout:    2 * time.Second,
				}
			}),
		},
		{
			id: component.NewIDWithName(component.MustNewType("k8s_auth"), "cache_off"),
			expected: configWith(func(cfg *Config) {
				cfg.Cache.TTL = 0
				cfg.Cache.FailureTTL = 0
			}),
		},
		{
			id: component.NewIDWithName(component.MustNewType("k8s_auth"), "authorization"),
			expected: authzConfig(ResourceAttributesConfig{
				Group:     "telemetry.opentelemetry.io",
				Resource:  "traces",
				Verb:      "create",
				Namespace: "team-a",
				Name:      "gateway",
			}),
		},
		{
			id: component.NewIDWithName(component.MustNewType("k8s_auth"), "authorization_headers"),
			expected: authzConfig(ResourceAttributesConfig{
				Resource:            "traces",
				Verb:                "create",
				NamespaceFromHeader: "x-tenant",
				NameFromHeader:      "x-stream",
			}),
		},
	}

	cm, err := confmaptest.LoadConf(filepath.Join("testdata", "config.yaml"))
	require.NoError(t, err)

	for _, tt := range tests {
		t.Run(tt.id.String(), func(t *testing.T) {
			t.Parallel()

			sub, err := cm.Sub(tt.id.String())
			require.NoError(t, err)

			cfg := createDefaultConfig()
			require.NoError(t, sub.Unmarshal(cfg))
			require.NoError(t, cfg.(*Config).Validate())
			require.Equal(t, tt.expected, cfg)
		})
	}
}
