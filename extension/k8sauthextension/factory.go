// SPDX-License-Identifier: Apache-2.0

package k8sauthextension // import "github.com/openshift/redhat-opentelemetry-collector/extension/k8sauthextension"

import (
	"context"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"

	"github.com/openshift/redhat-opentelemetry-collector/extension/k8sauthextension/internal/metadata"
)

// NewFactory creates a factory for the k8s_auth extension.
func NewFactory() extension.Factory {
	return extension.NewFactory(
		metadata.Type,
		createDefaultConfig,
		createExtension,
		metadata.ExtensionStability,
	)
}

// The defaults of the cache and of the API call limits.
//
// The two together say how many senders a replica of the gateway carries:
// every cached answer expires after ttl and has to be reviewed again, and the
// one limiter is shared by all senders and by both kinds of review, so a
// replica keeps about reviews_per_second × ttl answers fresh. With these
// defaults that is about 1500: about 1500 sending tokens with authentication
// alone, or about 750 with the access check and one destination each, because
// such a sender needs two answers.
//
// Above that, requests are rejected with the outcome limited, which is the
// signal to raise reviews_per_second, or ttl, or both.
const (
	defaultCacheTTL         = 30 * time.Second
	defaultCacheFailureTTL  = 10 * time.Second
	defaultCacheMaxEntries  = 10000
	defaultReviewsPerSecond = 50
	defaultReviewBurst      = 100
	defaultReviewTimeout    = 5 * time.Second
)

func createDefaultConfig() component.Config {
	return &Config{
		AuthType: AuthTypeServiceAccount,
		Cache: CacheConfig{
			TTL:        defaultCacheTTL,
			FailureTTL: defaultCacheFailureTTL,
			MaxEntries: defaultCacheMaxEntries,
		},
		Limits: LimitsConfig{
			ReviewsPerSecond: defaultReviewsPerSecond,
			Burst:            defaultReviewBurst,
			ReviewTimeout:    defaultReviewTimeout,
		},
	}
}

func createExtension(_ context.Context, set extension.Settings, cfg component.Config) (extension.Extension, error) {
	// The error is returned with a nil interface, not with the typed nil
	// pointer of the extension: a caller that checks the value against nil must
	// find nothing.
	ext, err := newExtension(cfg.(*Config), set)
	if err != nil {
		return nil, err
	}

	return ext, nil
}
