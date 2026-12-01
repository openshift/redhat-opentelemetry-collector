// SPDX-License-Identifier: Apache-2.0

package k8sauthextension // import "github.com/openshift/redhat-opentelemetry-collector/extension/k8sauthextension"

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/confmap"
)

// AuthType selects how the extension authenticates against the Kubernetes API
// server when it reviews tokens.
type AuthType string

const (
	// AuthTypeServiceAccount uses the service account of the pod the collector
	// runs in. This is the default and the only one meant for a deployment.
	AuthTypeServiceAccount AuthType = "serviceAccount"
	// AuthTypeKubeConfig uses the kubeconfig of the user running the collector,
	// which is useful for a local run outside a cluster.
	AuthTypeKubeConfig AuthType = "kubeConfig"
)

// Config defines the configuration for the k8s_auth extension.
type Config struct {
	// AuthType selects how the extension reaches the Kubernetes API server.
	AuthType AuthType `mapstructure:"auth_type"`
	// Audiences are the audiences a token must be valid for. When it is empty,
	// the extension sends no audience and the API server checks the token
	// against its own audience, which is what token passthrough needs.
	Audiences []string `mapstructure:"audiences"`
	// Authorization turns on the access check. Without it the extension only
	// authenticates.
	Authorization configoptional.Optional[AuthorizationConfig] `mapstructure:"authorization"`
	// Cache configures how long the answers of the API server are used.
	Cache CacheConfig `mapstructure:"cache"`
	// Limits configures what the extension asks the API server.
	Limits LimitsConfig `mapstructure:"limits"`
}

// CacheConfig configures the cache of review results. A sender that keeps
// sending is reviewed once per lifetime instead of once per request, which is
// what keeps the load on the API server down.
type CacheConfig struct {
	// TTL is how long an answer that lets a request through is used: an
	// authenticated token, an allowed access check. It is also how long a
	// sender keeps getting through after its token was revoked or its RBAC was
	// taken away, so a longer lifetime trades fewer API calls for a later
	// effect.
	TTL time.Duration `mapstructure:"ttl"`
	// FailureTTL is how long an answer that rejects a request is used: a token
	// the API server did not accept, a denied access check. It is shorter than
	// TTL, so that a sender whose RBAC was just granted is not kept out for
	// long. A lifetime of 0 turns the cache off for that kind of answer.
	FailureTTL time.Duration `mapstructure:"failure_ttl"`
	// MaxEntries is how many answers the cache holds. The least recently used
	// answer is dropped when it is full, which bounds the memory a sender with
	// many tokens or many destinations can make the collector use.
	MaxEntries int `mapstructure:"max_entries"`
}

// LimitsConfig configures the reviews the extension starts, so that a burst of
// requests the cache cannot answer does not overload the API server.
type LimitsConfig struct {
	// ReviewsPerSecond is how many reviews are started per second, over both
	// kinds of review and every sender. A request over the limit is rejected
	// at once; it is never queued, so a sender waits for nothing.
	ReviewsPerSecond float64 `mapstructure:"reviews_per_second"`
	// Burst is how many reviews may be started at the same instant, which is
	// what carries a collector that was just restarted with a cold cache.
	Burst int `mapstructure:"burst"`
	// ReviewTimeout bounds one API call, so that an API server that does not
	// answer does not hold requests.
	ReviewTimeout time.Duration `mapstructure:"review_timeout"`
}

// AuthorizationConfig configures the access check the extension runs after it
// authenticated a request.
type AuthorizationConfig struct {
	// ResourceAttributes are the resource attributes of the SubjectAccessReview
	// the extension sends for every authenticated request.
	ResourceAttributes ResourceAttributesConfig `mapstructure:"resource_attributes"`
}

// ResourceAttributesConfig names what a sender must be allowed to do. The
// group, the resource and the verb are the same for every request. The
// namespace and the name are either fixed, which answers "may this sender use
// this gateway", or taken from one request header each, which lets Kubernetes
// RBAC answer "may this sender write to the destination it asked for".
type ResourceAttributesConfig struct {
	// Group is the API group of the resource. An empty group is the core group.
	Group string `mapstructure:"group"`
	// Resource is the resource the sender must be allowed to act on.
	Resource string `mapstructure:"resource"`
	// Verb is the action the sender must be allowed to take, for example create.
	Verb string `mapstructure:"verb"`
	// Namespace is the namespace of the check, the same for every request.
	Namespace string `mapstructure:"namespace"`
	// NamespaceFromHeader names the request header that carries the namespace.
	NamespaceFromHeader string `mapstructure:"namespace_from_header"`
	// Name is the name of the check, the same for every request.
	Name string `mapstructure:"name"`
	// NameFromHeader names the request header that carries the name.
	NameFromHeader string `mapstructure:"name_from_header"`
}

// authorizationKey is the configuration key of the access check.
const authorizationKey = "authorization"

var _ confmap.Unmarshaler = (*Config)(nil)

// Unmarshal loads the configuration.
//
// It is implemented so that an authorization key with nothing under it is
// refused. Such a key leaves the optional block unset, which would turn the
// access check off without a word: an operator who comments out the resource
// attributes would get a gateway that accepts every authenticated sender for
// every destination. A configuration without the key at all means
// "authenticate only" and is loaded as it is.
func (c *Config) Unmarshal(conf *confmap.Conf) error {
	if conf == nil {
		return nil
	}

	if conf.IsSet(authorizationKey) && conf.Get(authorizationKey) == nil {
		return fmt.Errorf("%s must not be empty: remove the key or set resource_attributes", authorizationKey)
	}

	// The configuration of this call has the top-level unmarshaler turned off,
	// so this does not call Unmarshal again.
	return conf.Unmarshal(c)
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	switch c.AuthType {
	case AuthTypeServiceAccount, AuthTypeKubeConfig:
	default:
		return fmt.Errorf("unknown auth_type %q: must be %q or %q",
			c.AuthType, AuthTypeServiceAccount, AuthTypeKubeConfig)
	}

	for i, audience := range c.Audiences {
		if audience == "" {
			return fmt.Errorf("audiences[%d] must not be empty", i)
		}
	}

	if authorization := c.Authorization.Get(); authorization != nil {
		if err := authorization.ResourceAttributes.validate(); err != nil {
			return fmt.Errorf("authorization::resource_attributes: %w", err)
		}
	}

	if err := c.Cache.validate(); err != nil {
		return fmt.Errorf("cache: %w", err)
	}
	if err := c.Limits.validate(); err != nil {
		return fmt.Errorf("limits: %w", err)
	}

	return nil
}

// validate checks the cache. A lifetime of zero is allowed and turns the cache
// off for that kind of answer; room for an entry is required, because a cache
// that cannot hold one is no cache at all.
func (c *CacheConfig) validate() error {
	if c.TTL < 0 {
		return errors.New("ttl must not be negative")
	}
	if c.FailureTTL < 0 {
		return errors.New("failure_ttl must not be negative")
	}
	if c.MaxEntries < 1 {
		return errors.New("max_entries must be at least 1")
	}

	return nil
}

// validate checks the limits. A rate or a burst of zero would reject every
// request the cache cannot answer, and a timeout of zero every review, so none
// of them may be turned off.
func (c *LimitsConfig) validate() error {
	// The condition is written the other way round on purpose: a rate of NaN is
	// not "<= 0". An infinite rate is refused as well, because neither of the
	// two is a rate the limiter keeps: it would let every review through.
	if !(c.ReviewsPerSecond > 0) || math.IsInf(c.ReviewsPerSecond, 0) {
		return errors.New("reviews_per_second must be a finite number greater than 0")
	}
	if c.Burst < 1 {
		return errors.New("burst must be at least 1")
	}
	if c.ReviewTimeout <= 0 {
		return errors.New("review_timeout must be greater than 0")
	}

	return nil
}

// validate checks the resource attributes of the access check. The group may be
// empty, because that is the core API group; the resource and the verb say what
// the check is about and are required.
func (c *ResourceAttributesConfig) validate() error {
	if c.Resource == "" {
		return errors.New("resource must not be empty")
	}
	if c.Verb == "" {
		return errors.New("verb must not be empty")
	}

	if c.Namespace != "" && c.NamespaceFromHeader != "" {
		return errors.New("namespace and namespace_from_header must not both be set")
	}
	if c.Name != "" && c.NameFromHeader != "" {
		return errors.New("name and name_from_header must not both be set")
	}

	if err := validateDestinationHeader("namespace_from_header", c.NamespaceFromHeader); err != nil {
		return err
	}
	if err := validateDestinationHeader("name_from_header", c.NameFromHeader); err != nil {
		return err
	}
	if c.NamespaceFromHeader != "" && strings.EqualFold(c.NamespaceFromHeader, c.NameFromHeader) {
		return fmt.Errorf("name_from_header must differ from namespace_from_header %q: "+
			"one header cannot carry two destinations", c.NamespaceFromHeader)
	}

	return nil
}

// validateDestinationHeader checks the name of the header a destination is
// taken from. An empty name means that the destination does not come from a
// header. The authorization header is refused, so that a token can never become
// a destination.
func validateDestinationHeader(field, name string) error {
	if name == "" {
		return nil
	}
	if !validHeaderName(name) {
		return fmt.Errorf("%s %q is not a valid header name", field, name)
	}
	if strings.EqualFold(name, authorizationHeader) {
		return fmt.Errorf("%s must not be %q: the token is no destination", field, authorizationHeader)
	}

	return nil
}
