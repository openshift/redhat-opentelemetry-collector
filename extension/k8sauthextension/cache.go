// SPDX-License-Identifier: Apache-2.0

package k8sauthextension // import "github.com/openshift/redhat-opentelemetry-collector/extension/k8sauthextension"

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

// The kinds of review a key belongs to. The kind is part of the key, so that
// the two reviews of one token can never share an answer.
const (
	keyKindToken  byte = 1
	keyKindAccess byte = 2
)

// cacheKey identifies the answer of the API server about one review.
//
// It is a hash, not the parts it is made of: a sender chooses its token and,
// where the configuration takes the destination from a header, the destination
// as well, so a key that is held next to a decision, or used as the key of a
// shared review, must carry neither of them.
type cacheKey [sha256.Size]byte

// tokenKey is the key of the review of a token.
func tokenKey(token string) cacheKey {
	return reviewKey(keyKindToken, token)
}

// accessKey is the key of the access check of one identity for one
// destination. The group, the resource and the verb of the check are the same
// for every request of an extension, so only what a request brings is part of
// the key.
//
// The identity belongs in the key because the API server decides on the groups
// and the extra details the review carries, and because a decision can outlive
// the answer about the token it was made with: it is stored later. A user whose
// groups change gets another identity and is asked about again.
func accessKey(token string, id *identity, a accessAttributes) cacheKey {
	return reviewKey(keyKindAccess, token, string(id.fingerprint[:]), a.namespace, a.name)
}

// reviewKey hashes the kind of a review and the parts that make it.
func reviewKey(kind byte, parts ...string) cacheKey {
	// A hash accepts every write and never fails, so no error is checked.
	digest := sha256.New()
	digest.Write([]byte{kind})
	digestParts(digest, parts...)

	// The digest is one hash long, so the conversion cannot fail.
	return cacheKey(digest.Sum(nil))
}

// digestParts writes parts into digest, each of them with its length, so that
// no two sets of parts can hash the same way: the parts ("ab", "c") and
// ("a", "bc") are different. A caller that writes a list of parts whose length
// can change writes digestCount first, so that two lists next to each other
// cannot be read as one.
func digestParts(digest hash.Hash, parts ...string) {
	var length [8]byte
	for _, part := range parts {
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		digest.Write(length[:])
		digest.Write([]byte(part))
	}
}

// digestCount writes how many parts follow.
func digestCount(digest hash.Hash, count int) {
	var framed [8]byte
	binary.BigEndian.PutUint64(framed[:], uint64(count))
	digest.Write(framed[:])
}

// flight is the key of a shared review: the bytes of the key, which the
// singleflight group needs as a string.
func (k cacheKey) flight() string {
	return string(k[:])
}

// cacheEntry is one answer of the API server and the instant it stops counting.
type cacheEntry struct {
	// value is the result of the review: a tokenResult or an accessResult, as
	// the kind of the key says.
	value any
	// expires is the first instant the entry is no longer a hit.
	expires time.Time
}

// resultCache holds the definite answers of the API server for a while, so
// that a sender that keeps sending costs one review per lifetime instead of one
// per request. It is safe for concurrent use, and it never holds a lock while
// a review runs: a review is made outside it, and only its answer is put in.
type resultCache struct {
	entries *lru.Cache[cacheKey, cacheEntry]
	// ttl is how long an answer that lets a request through counts,
	// failureTTL how long one that rejects it does. A lifetime of 0 turns the
	// cache off for that kind of answer.
	ttl        time.Duration
	failureTTL time.Duration
	// now is the clock of the lifetimes. The tests replace it.
	now func() time.Time
}

func newResultCache(cfg CacheConfig, now func() time.Time) (*resultCache, error) {
	entries, err := lru.New[cacheKey, cacheEntry](cfg.MaxEntries)
	if err != nil {
		return nil, fmt.Errorf("cannot build the cache of review results: %w", err)
	}

	return &resultCache{
		entries:    entries,
		ttl:        cfg.TTL,
		failureTTL: cfg.FailureTTL,
		now:        now,
	}, nil
}

// get returns the answer of the API server about a review. It reports false
// when the cache holds none, or holds one that has expired; an expired answer
// is dropped.
func (c *resultCache) get(key cacheKey) (any, bool) {
	entry, ok := c.entries.Get(key)
	if !ok {
		return nil, false
	}

	// An answer stored at T with a lifetime of L counts while the clock is
	// before T+L, and is a miss from T+L on.
	if !c.now().Before(entry.expires) {
		// Another review of the same key may have stored a fresh answer between
		// the two calls, which this drops; that costs one more review and never
		// lets a request through.
		c.entries.Remove(key)

		return nil, false
	}

	return entry.value, true
}

// put stores the answer of the API server about a review. positive picks the
// lifetime: ttl for an answer that lets a request through, failure_ttl for one
// that rejects it. Only a definite answer is ever put in: an error, a timeout
// and a rejected review are no answer about the sender.
func (c *resultCache) put(key cacheKey, value any, positive bool) {
	lifetime := c.failureTTL
	if positive {
		lifetime = c.ttl
	}
	if lifetime <= 0 {
		// The cache is off for this kind of answer.
		return
	}

	c.entries.Add(key, cacheEntry{value: value, expires: c.now().Add(lifetime)})
}
