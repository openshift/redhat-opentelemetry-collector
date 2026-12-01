// SPDX-License-Identifier: Apache-2.0

package k8sauthextension

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
)

// clockStart is the instant every fake clock of the tests starts at.
var clockStart = time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC)

// fakeClock is the clock of a test: it moves only when the test moves it, so
// that a test of a lifetime or of a rate limit never waits.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: clockStart}
}

// Now is the clock function the extension is given. It is called from the
// goroutines of the reviews as well, so it is guarded.
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

// advance moves the clock, which is what the tests do instead of waiting.
func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.now = c.now.Add(d)
}

// testCacheConfig is the cache of the cache tests: lifetimes that differ, so
// that a test can tell which one an entry got.
func testCacheConfig() CacheConfig {
	return CacheConfig{TTL: 30 * time.Second, FailureTTL: 10 * time.Second, MaxEntries: 100}
}

// testIdentity is the authenticated user of the key tests.
func testIdentity() *identity {
	return newIdentity(authenticationv1.UserInfo{
		Username: "system:serviceaccount:team-a:agent",
		UID:      "11111111-2222-3333-4444-555555555555",
		Groups:   []string{"system:serviceaccounts", "writers"},
		Extra: map[string]authenticationv1.ExtraValue{
			"authentication.kubernetes.io/pod-name": {"agent-0"},
		},
	})
}

// changedIdentity is testIdentity with change applied to the user, which is how
// the tests build a user that differs in one detail.
func changedIdentity(change func(*authenticationv1.UserInfo)) *identity {
	user := testIdentity().user
	change(&user)

	return newIdentity(user)
}

func TestCacheKey(t *testing.T) {
	t.Parallel()

	t.Run("the same review gives the same key", func(t *testing.T) {
		t.Parallel()

		require.Equal(t, tokenKey("a"), tokenKey("a"))
		// The two identities are built twice from the same user: an identity
		// that did not change gives the same key, so a decision is reused.
		require.Equal(t, accessKey("a", testIdentity(), accessAttributes{namespace: "team-a", name: "gateway"}),
			accessKey("a", testIdentity(), accessAttributes{namespace: "team-a", name: "gateway"}))
		require.Equal(t, testIdentity().fingerprint, testIdentity().fingerprint)
	})

	t.Run("different reviews give different keys", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name string
			a, b cacheKey
		}{
			{
				name: "another token",
				a:    tokenKey("a"),
				b:    tokenKey("b"),
			},
			{
				name: "the same token for the other kind of review",
				a:    tokenKey("a"),
				b:    accessKey("a", testIdentity(), accessAttributes{}),
			},
			{
				name: "another namespace",
				a:    accessKey("a", testIdentity(), accessAttributes{namespace: "team-a", name: "gateway"}),
				b:    accessKey("a", testIdentity(), accessAttributes{namespace: "team-b", name: "gateway"}),
			},
			{
				name: "another name",
				a:    accessKey("a", testIdentity(), accessAttributes{namespace: "team-a", name: "gateway"}),
				b:    accessKey("a", testIdentity(), accessAttributes{namespace: "team-a", name: "ingest"}),
			},
			{
				name: "another token for the same destination",
				a:    accessKey("a", testIdentity(), accessAttributes{namespace: "team-a"}),
				b:    accessKey("b", testIdentity(), accessAttributes{namespace: "team-a"}),
			},
			{
				name: "the parts are framed: the same text split in another way",
				a:    accessKey("a", testIdentity(), accessAttributes{namespace: "ab", name: "c"}),
				b:    accessKey("a", testIdentity(), accessAttributes{namespace: "a", name: "bc"}),
			},
			{
				name: "a destination that is empty on the other side",
				a:    accessKey("a", testIdentity(), accessAttributes{namespace: "team-a"}),
				b:    accessKey("a", testIdentity(), accessAttributes{name: "team-a"}),
			},
			{
				name: "a user with another group",
				a:    accessKey("a", testIdentity(), accessAttributes{namespace: "team-a"}),
				b: accessKey("a", changedIdentity(func(user *authenticationv1.UserInfo) {
					user.Groups = []string{"system:serviceaccounts"}
				}), accessAttributes{namespace: "team-a"}),
			},
			{
				name: "a user with one more group",
				a:    accessKey("a", testIdentity(), accessAttributes{namespace: "team-a"}),
				b: accessKey("a", changedIdentity(func(user *authenticationv1.UserInfo) {
					user.Groups = append(user.Groups, "readers")
				}), accessAttributes{namespace: "team-a"}),
			},
			{
				name: "a user with another UID",
				a:    accessKey("a", testIdentity(), accessAttributes{namespace: "team-a"}),
				b: accessKey("a", changedIdentity(func(user *authenticationv1.UserInfo) {
					user.UID = "99999999-2222-3333-4444-555555555555"
				}), accessAttributes{namespace: "team-a"}),
			},
			{
				name: "a user with another name",
				a:    accessKey("a", testIdentity(), accessAttributes{namespace: "team-a"}),
				b: accessKey("a", changedIdentity(func(user *authenticationv1.UserInfo) {
					user.Username = "system:serviceaccount:team-a:other"
				}), accessAttributes{namespace: "team-a"}),
			},
			{
				name: "a user with another value of one extra detail",
				a:    accessKey("a", testIdentity(), accessAttributes{namespace: "team-a"}),
				b: accessKey("a", changedIdentity(func(user *authenticationv1.UserInfo) {
					user.Extra = map[string]authenticationv1.ExtraValue{
						"authentication.kubernetes.io/pod-name": {"agent-1"},
					}
				}), accessAttributes{namespace: "team-a"}),
			},
			{
				name: "a user with one more extra detail",
				a:    accessKey("a", testIdentity(), accessAttributes{namespace: "team-a"}),
				b: accessKey("a", changedIdentity(func(user *authenticationv1.UserInfo) {
					user.Extra["authentication.kubernetes.io/node-name"] = authenticationv1.ExtraValue{"worker-1"}
				}), accessAttributes{namespace: "team-a"}),
			},
			{
				name: "a user whose extra values moved to another key",
				a: accessKey("a", changedIdentity(func(user *authenticationv1.UserInfo) {
					user.Extra = map[string]authenticationv1.ExtraValue{"a": {"b"}, "c": {"d"}}
				}), accessAttributes{namespace: "team-a"}),
				b: accessKey("a", changedIdentity(func(user *authenticationv1.UserInfo) {
					user.Extra = map[string]authenticationv1.ExtraValue{"a": {}, "b": {"c", "d"}}
				}), accessAttributes{namespace: "team-a"}),
			},
			{
				name: "a user whose group moved into an extra detail",
				a: accessKey("a", changedIdentity(func(user *authenticationv1.UserInfo) {
					user.Groups = []string{"writers"}
					user.Extra = nil
				}), accessAttributes{namespace: "team-a"}),
				b: accessKey("a", changedIdentity(func(user *authenticationv1.UserInfo) {
					user.Groups = nil
					user.Extra = map[string]authenticationv1.ExtraValue{"writers": nil}
				}), accessAttributes{namespace: "team-a"}),
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				require.NotEqual(t, tt.a, tt.b)
			})
		}
	})

	// A sender chooses its token, and where the destination comes from a header
	// it chooses that too, so neither may be readable from a key. The identity
	// comes from the API server, and a key is no place for it either.
	t.Run("no key holds the text of the token or of the identity", func(t *testing.T) {
		t.Parallel()

		const (
			token = "distinctive-token-value"
			user  = "distinctive-user-name"
			group = "distinctive-group-name"
			extra = "distinctive-extra-value"
		)

		id := newIdentity(authenticationv1.UserInfo{
			Username: user,
			UID:      "11111111-2222-3333-4444-555555555555",
			Groups:   []string{group},
			Extra: map[string]authenticationv1.ExtraValue{
				"authentication.kubernetes.io/pod-name": {extra},
			},
		})

		keys := map[string]cacheKey{
			"token":  tokenKey(token),
			"access": accessKey(token, id, accessAttributes{namespace: "team-a", name: "gateway"}),
			"access with the token as the destination": accessKey(token, id, accessAttributes{namespace: token, name: token}),
		}

		for name, key := range keys {
			printed := fmt.Sprintf("%v %s %q", key, key.flight(), key.flight())
			for _, secret := range []string{token, user, group, extra} {
				require.False(t, bytes.Contains(key[:], []byte(secret)),
					"the bytes of the %s key carry %q", name, secret)
				require.NotContains(t, key.flight(), secret, "the flight key of the %s key", name)
				require.NotContains(t, printed, secret, "a printed %s key", name)
			}
		}
	})

	t.Run("the flight key of a review is the key itself", func(t *testing.T) {
		t.Parallel()

		key := tokenKey("a")
		require.Equal(t, string(key[:]), key.flight())
		require.NotEqual(t, tokenKey("b").flight(), key.flight())
	})
}

func TestResultCache(t *testing.T) {
	t.Parallel()

	positive := tokenResult{authenticated: true}
	negative := tokenResult{reason: reasonNotAuthenticated}

	t.Run("a positive answer is a hit until ttl ends", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		cache, err := newResultCache(testCacheConfig(), clock.Now)
		require.NoError(t, err)

		key := tokenKey("a")
		cache.put(key, positive, true)

		value, ok := cache.get(key)
		require.True(t, ok)
		require.Equal(t, positive, value)

		clock.advance(30*time.Second - time.Nanosecond)
		value, ok = cache.get(key)
		require.True(t, ok, "an entry is a hit until its lifetime ends")
		require.Equal(t, positive, value)

		clock.advance(time.Nanosecond)
		_, ok = cache.get(key)
		require.False(t, ok, "an entry is a miss from the end of its lifetime on")
	})

	t.Run("a negative answer is a hit until failure_ttl ends", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		cache, err := newResultCache(testCacheConfig(), clock.Now)
		require.NoError(t, err)

		key := tokenKey("a")
		cache.put(key, negative, false)

		clock.advance(10*time.Second - time.Nanosecond)
		value, ok := cache.get(key)
		require.True(t, ok)
		require.Equal(t, negative, value)

		clock.advance(time.Nanosecond)
		_, ok = cache.get(key)
		require.False(t, ok, "a negative answer gets the shorter lifetime")
	})

	t.Run("an expired entry is dropped", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		cache, err := newResultCache(testCacheConfig(), clock.Now)
		require.NoError(t, err)

		key := tokenKey("a")
		cache.put(key, positive, true)
		clock.advance(30 * time.Second)

		_, ok := cache.get(key)
		require.False(t, ok)
		require.Zero(t, cache.entries.Len(), "an expired entry does not stay in the cache")
	})

	t.Run("a lifetime of zero stores nothing", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name     string
			cfg      CacheConfig
			value    any
			positive bool
		}{
			{
				name:     "ttl zero",
				cfg:      CacheConfig{FailureTTL: 10 * time.Second, MaxEntries: 100},
				value:    positive,
				positive: true,
			},
			{
				name:  "failure_ttl zero",
				cfg:   CacheConfig{TTL: 30 * time.Second, MaxEntries: 100},
				value: negative,
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				clock := newFakeClock()
				cache, err := newResultCache(tt.cfg, clock.Now)
				require.NoError(t, err)

				key := tokenKey("a")
				cache.put(key, tt.value, tt.positive)
				_, ok := cache.get(key)
				require.False(t, ok, "a lifetime of zero turns the cache off for that answer")
				require.Zero(t, cache.entries.Len())
			})
		}

		t.Run("the other kind of answer is still stored", func(t *testing.T) {
			t.Parallel()

			clock := newFakeClock()
			cache, err := newResultCache(CacheConfig{TTL: 30 * time.Second, MaxEntries: 100}, clock.Now)
			require.NoError(t, err)

			cache.put(tokenKey("a"), positive, true)
			_, ok := cache.get(tokenKey("a"))
			require.True(t, ok)
		})
	})

	t.Run("the least recently used answer is evicted", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		cfg := testCacheConfig()
		cfg.MaxEntries = 2
		cache, err := newResultCache(cfg, clock.Now)
		require.NoError(t, err)

		first, second, third := tokenKey("a"), tokenKey("b"), tokenKey("c")
		cache.put(first, positive, true)
		cache.put(second, positive, true)

		_, ok := cache.get(first)
		require.True(t, ok, "reading the first answer makes the second the least recently used one")

		cache.put(third, positive, true)

		_, ok = cache.get(second)
		require.False(t, ok, "the least recently used answer was evicted")
		_, ok = cache.get(first)
		require.True(t, ok)
		_, ok = cache.get(third)
		require.True(t, ok)
	})

	t.Run("both kinds of answer live in one cache", func(t *testing.T) {
		t.Parallel()

		clock := newFakeClock()
		cache, err := newResultCache(testCacheConfig(), clock.Now)
		require.NoError(t, err)

		allowed := accessResult{allowed: true}
		cache.put(tokenKey("a"), positive, true)
		cache.put(accessKey("a", testIdentity(), accessAttributes{namespace: "team-a"}), allowed, true)

		value, ok := cache.get(tokenKey("a"))
		require.True(t, ok)
		require.Equal(t, positive, value)

		value, ok = cache.get(accessKey("a", testIdentity(), accessAttributes{namespace: "team-a"}))
		require.True(t, ok)
		require.Equal(t, allowed, value)
	})

	t.Run("a cache of less than one entry is refused", func(t *testing.T) {
		t.Parallel()

		cfg := testCacheConfig()
		cfg.MaxEntries = 0
		_, err := newResultCache(cfg, newFakeClock().Now)
		require.Error(t, err, "the cache must not be built without room for an entry")
		require.NotEmpty(t, strings.TrimSpace(err.Error()))
	})
}
