// SPDX-License-Identifier: Apache-2.0

package k8sauthextension

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/client"
)

func TestHeaderValues(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		sources  map[string][]string
		header   string
		expected []string
	}{
		{name: "nil sources", sources: nil, header: "x-tenant", expected: nil},
		{
			name:     "exact key",
			sources:  map[string][]string{"x-tenant": {"a"}},
			header:   "x-tenant",
			expected: []string{"a"},
		},
		{
			name:     "key differing in case",
			sources:  map[string][]string{"X-Tenant": {"a", "b"}},
			header:   "x-tenant",
			expected: []string{"a", "b"},
		},
		{
			name:     "other keys ignored",
			sources:  map[string][]string{"x-other": {"a"}},
			header:   "x-tenant",
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tt.expected, headerValues(tt.sources, tt.header))
		})
	}
}

func TestHeaderValuesCollectsEveryCaseVariant(t *testing.T) {
	t.Parallel()

	values := headerValues(map[string][]string{
		"Authorization": {"a"},
		"authorization": {"b"},
	}, "authorization")
	require.ElementsMatch(t, []string{"a", "b"}, values)
}

func TestDestinationValue(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		sources  map[string][]string
		expected string
		err      error
	}{
		{
			name:     "one value",
			sources:  map[string][]string{"x-tenant": {"team-a"}},
			expected: "team-a",
		},
		{
			name:     "key differing in case",
			sources:  map[string][]string{"X-Tenant": {"team-a"}},
			expected: "team-a",
		},
		{
			name:     "the value is taken as it is",
			sources:  map[string][]string{"x-tenant": {" team-a "}},
			expected: " team-a ",
		},
		{name: "no sources", err: errHeaderMissing},
		{
			name:    "header missing",
			sources: map[string][]string{"x-other": {"team-a"}},
			err:     errHeaderMissing,
		},
		{
			name:    "empty value",
			sources: map[string][]string{"x-tenant": {""}},
			err:     errHeaderMissing,
		},
		{
			name:    "two values",
			sources: map[string][]string{"x-tenant": {"team-a", "team-b"}},
			err:     errHeaderRepeated,
		},
		{
			name: "two case variants of the key",
			sources: map[string][]string{
				"X-Tenant": {"team-a"},
				"x-tenant": {"team-b"},
			},
			err: errHeaderRepeated,
		},
		{
			name:    "one value joined with a comma",
			sources: map[string][]string{"x-tenant": {"team-a,team-b"}},
			err:     errHeaderRepeated,
		},
		{
			name:    "an empty value joined with a comma",
			sources: map[string][]string{"x-tenant": {"team-a,"}},
			err:     errHeaderRepeated,
		},
		{
			name:     "as long as a Kubernetes name",
			sources:  map[string][]string{"x-tenant": {strings.Repeat("a", 253)}},
			expected: strings.Repeat("a", 253),
		},
		{
			name:    "one byte longer than a Kubernetes name",
			sources: map[string][]string{"x-tenant": {strings.Repeat("a", 254)}},
			err:     errHeaderInvalid,
		},
		{
			name: "as many bytes as a Kubernetes name in fewer characters",
			// Two bytes per character: the bound is a bound on the bytes the
			// API server and a log line carry, not on the characters.
			sources:  map[string][]string{"x-tenant": {strings.Repeat("\u00e9", 126) + "a"}},
			expected: strings.Repeat("\u00e9", 126) + "a",
		},
		{
			name:    "one byte over the bound in fewer characters",
			sources: map[string][]string{"x-tenant": {strings.Repeat("\u00e9", 127)}},
			err:     errHeaderInvalid,
		},
		{
			name:    "a value that is not valid UTF-8",
			sources: map[string][]string{"x-tenant": {"team-\xff"}},
			err:     errHeaderInvalid,
		},
		{
			name:    "a value that is a lone surrogate half",
			sources: map[string][]string{"x-tenant": {"team-\xed\xa0\x80"}},
			err:     errHeaderInvalid,
		},
		{
			name:    "a value with a tab",
			sources: map[string][]string{"x-tenant": {"team\ta"}},
			err:     errHeaderInvalid,
		},
		{
			name:    "a value with a newline",
			sources: map[string][]string{"x-tenant": {"team\na"}},
			err:     errHeaderInvalid,
		},
		{
			name:    "a value with a null byte",
			sources: map[string][]string{"x-tenant": {"team\x00a"}},
			err:     errHeaderInvalid,
		},
		{
			name:    "a value with a delete character",
			sources: map[string][]string{"x-tenant": {"team\x7fa"}},
			err:     errHeaderInvalid,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			value, err := destinationValue(tt.sources, "x-tenant")
			if tt.err == nil {
				require.NoError(t, err)
				require.Equal(t, tt.expected, value)
				return
			}
			require.ErrorIs(t, err, tt.err)
			require.Empty(t, value, "no value is returned with an error")
		})
	}
}

func TestBearerToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		sources map[string][]string
		token   string
		// value is the header value the token came from, which is what a
		// pipeline forwards.
		value string
		ok    bool
	}{
		{
			name:    "canonical scheme",
			sources: map[string][]string{"authorization": {"Bearer t"}},
			token:   "t",
			value:   "Bearer t",
			ok:      true,
		},
		{
			name:    "lower case scheme",
			sources: map[string][]string{"authorization": {"bearer t"}},
			token:   "t",
			value:   "bearer t",
			ok:      true,
		},
		{
			name:    "upper case key",
			sources: map[string][]string{"AUTHORIZATION": {"Bearer t"}},
			token:   "t",
			value:   "Bearer t",
			ok:      true,
		},
		{name: "no sources", sources: nil},
		{name: "header missing", sources: map[string][]string{"x-other": {"Bearer t"}}},
		{name: "empty value", sources: map[string][]string{"authorization": {""}}},
		{name: "scheme only", sources: map[string][]string{"authorization": {"Bearer"}}},
		{name: "scheme and space", sources: map[string][]string{"authorization": {"Bearer "}}},
		{name: "two spaces before the token", sources: map[string][]string{"authorization": {"Bearer  t"}}},
		{name: "trailing space after the token", sources: map[string][]string{"authorization": {"Bearer t "}}},
		{name: "two words after the scheme", sources: map[string][]string{"authorization": {"Bearer a b"}}},
		{name: "other scheme", sources: map[string][]string{"authorization": {"Basic x"}}},
		{name: "no scheme", sources: map[string][]string{"authorization": {"t"}}},
		{name: "two values", sources: map[string][]string{"authorization": {"Bearer a", "Bearer b"}}},
		{
			name: "two case variants of the key",
			sources: map[string][]string{
				"Authorization": {"Bearer a"},
				"authorization": {"Bearer b"},
			},
		},
		{
			name:    "a token as long as the bound allows",
			sources: map[string][]string{"authorization": {"Bearer " + strings.Repeat("t", 65536)}},
			token:   strings.Repeat("t", 65536),
			value:   "Bearer " + strings.Repeat("t", 65536),
			ok:      true,
		},
		{
			name:    "a token one byte over the bound",
			sources: map[string][]string{"authorization": {"Bearer " + strings.Repeat("t", 65537)}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			token, value, ok := bearerToken(tt.sources)
			require.Equal(t, tt.ok, ok)
			require.Equal(t, tt.token, token)
			require.Equal(t, tt.value, value,
				"the header value is what the request metadata is compared against")
		})
	}
}

// TestMetadataCheck pins the whole rule about one header: the value the
// extension read is checked only when the client details of the request carry
// that same value, or carry nothing of the request at all.
func TestMetadataCheck(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		metadata map[string][]string
		header   string
		checked  string
		err      error
	}{
		{
			name:     "the client details carry the value that was checked",
			metadata: map[string][]string{"x-tenant": {"team-a"}, "host": {"gateway"}},
			header:   "x-tenant",
			checked:  "team-a",
		},
		{
			name:     "no metadata at all",
			metadata: nil,
			header:   "x-tenant",
			checked:  "team-a",
		},
		{
			name:     "no metadata at all for an authorization header",
			metadata: nil,
			header:   authorizationHeader,
			checked:  "Bearer t",
		},
		{
			// The value came from the URL query: the receiver cloned the client
			// details from the headers, and no header of this name was there.
			name:     "the metadata is populated and has no value for the header",
			metadata: map[string][]string{"host": {"gateway"}},
			header:   "x-tenant",
			checked:  "team-a",
			err:      errHeaderNotInMetadata,
		},
		{
			name:     "the metadata is populated and has no authorization header",
			metadata: map[string][]string{"host": {"gateway"}},
			header:   authorizationHeader,
			checked:  "Bearer t",
			err:      errHeaderNotInMetadata,
		},
		{
			// A key with no value forwards nothing either.
			name:     "the metadata has the key with an empty list of values",
			metadata: map[string][]string{"x-tenant": {}},
			header:   "x-tenant",
			checked:  "team-a",
			err:      errHeaderNotInMetadata,
		},
		{
			name:     "the metadata carries another value",
			metadata: map[string][]string{"x-tenant": {"team-b"}},
			header:   "x-tenant",
			checked:  "team-a",
			err:      errHeaderNotForwarded,
		},
		{
			name:     "the metadata carries two values",
			metadata: map[string][]string{"x-tenant": {"team-a", "team-b"}},
			header:   "x-tenant",
			checked:  "team-a",
			err:      errHeaderNotForwarded,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := metadataCheck(client.NewMetadata(tt.metadata), tt.header, tt.checked)
			if tt.err == nil {
				require.NoError(t, err)

				return
			}
			require.ErrorIs(t, err, tt.err)
		})
	}
}

// TestMetadataMisses pins the question of the rule that is about the client
// details alone: are they populated, and do they carry the header.
func TestMetadataMisses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		metadata map[string][]string
		header   string
		misses   bool
	}{
		{
			name:     "no metadata at all",
			metadata: nil,
			header:   "x-tenant",
		},
		{
			name:     "an empty map",
			metadata: map[string][]string{},
			header:   "x-tenant",
		},
		{
			name:     "the header is there",
			metadata: map[string][]string{"x-tenant": {"team-a"}},
			header:   "x-tenant",
		},
		{
			name:     "the header is there under another case",
			metadata: map[string][]string{"X-Tenant": {"team-a"}},
			header:   "x-tenant",
		},
		{
			name:     "another header is there",
			metadata: map[string][]string{"host": {"gateway"}},
			header:   "x-tenant",
			misses:   true,
		},
		{
			name:     "the header is there with no value",
			metadata: map[string][]string{"x-tenant": {}},
			header:   "x-tenant",
			misses:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tt.misses, metadataMisses(client.NewMetadata(tt.metadata), tt.header))
		})
	}
}

// TestMetadataAgrees pins the comparison between the value the extension read
// from the headers of a request and the value its client details carry, which
// is what a pipeline forwards.
func TestMetadataAgrees(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		metadata map[string][]string
		header   string
		checked  string
		agrees   bool
	}{
		{
			name:     "the same value",
			metadata: map[string][]string{"x-tenant": {"team-a"}},
			header:   "x-tenant",
			checked:  "team-a",
			agrees:   true,
		},
		{
			name:     "the key differs in case",
			metadata: map[string][]string{"X-Tenant": {"team-a"}},
			header:   "x-tenant",
			checked:  "team-a",
			agrees:   true,
		},
		{
			name:     "the header the configuration asks for differs in case",
			metadata: map[string][]string{"x-tenant": {"team-a"}},
			header:   "X-Tenant",
			checked:  "team-a",
			agrees:   true,
		},
		{
			name:     "a bearer header",
			metadata: map[string][]string{"authorization": {"Bearer t"}},
			header:   authorizationHeader,
			checked:  "Bearer t",
			agrees:   true,
		},
		{
			name:     "no metadata at all",
			metadata: nil,
			header:   "x-tenant",
			checked:  "team-a",
			agrees:   true,
		},
		{
			name:     "no value for this header",
			metadata: map[string][]string{"x-other": {"team-a"}},
			header:   "x-tenant",
			checked:  "team-a",
			agrees:   true,
		},
		{
			name:     "an empty list of values",
			metadata: map[string][]string{"x-tenant": {}},
			header:   "x-tenant",
			checked:  "team-a",
			agrees:   true,
		},
		{
			name:     "another value",
			metadata: map[string][]string{"x-tenant": {"team-b"}},
			header:   "x-tenant",
			checked:  "team-a",
		},
		{
			name:     "a value that differs in case",
			metadata: map[string][]string{"x-tenant": {"Team-A"}},
			header:   "x-tenant",
			checked:  "team-a",
		},
		{
			name:     "a value with space around it",
			metadata: map[string][]string{"x-tenant": {" team-a"}},
			header:   "x-tenant",
			checked:  "team-a",
		},
		{
			name:     "an empty value",
			metadata: map[string][]string{"x-tenant": {""}},
			header:   "x-tenant",
			checked:  "team-a",
		},
		{
			name:     "two values, the first of them the one that was checked",
			metadata: map[string][]string{"x-tenant": {"team-a", "team-b"}},
			header:   "x-tenant",
			checked:  "team-a",
		},
		{
			name:     "the same value twice",
			metadata: map[string][]string{"x-tenant": {"team-a", "team-a"}},
			header:   "x-tenant",
			checked:  "team-a",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tt.agrees, metadataAgrees(client.NewMetadata(tt.metadata), tt.header, tt.checked))
		})
	}
}
