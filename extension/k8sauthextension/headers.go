// SPDX-License-Identifier: Apache-2.0

package k8sauthextension // import "github.com/openshift/redhat-opentelemetry-collector/extension/k8sauthextension"

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"go.opentelemetry.io/collector/client"
)

const (
	// authorizationHeader carries the bearer token of a request.
	authorizationHeader = "authorization"
	// bearerScheme is the only authorization scheme the extension accepts.
	bearerScheme = "bearer"
	// maxTokenBytes is the longest bearer token the extension reviews. A real
	// token is a few hundred bytes; a value far over that is no token, and
	// hashing it or sending it to the API server would be work a sender chose.
	maxTokenBytes = 64 * 1024
	// maxDestinationBytes is the longest destination value the extension
	// accepts: the longest name Kubernetes accepts. A longer value can name no
	// resource of a cluster.
	maxDestinationBytes = 253
	// headerNameChars are the characters an HTTP field name is made of, the
	// token characters of RFC 9110.
	headerNameChars = "!#$%&'*+-.^_`|~" +
		"0123456789" +
		"abcdefghijklmnopqrstuvwxyz" +
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

// The problems a destination header has. They name the problem in the log line;
// the sender gets one of the fixed destination errors of errors.go instead: a
// header with no value is errDestinationMissing, a value that is not certain
// (repeated, not the one a pipeline forwards, or not in the request metadata at
// all) is errDestinationRepeated, and a value that cannot be used is
// errDestinationInvalid.
var (
	errHeaderMissing  = errors.New("the header has no value")
	errHeaderRepeated = errors.New("the header has more than one value")
	// errHeaderInvalid means the value of the header is not one the extension
	// uses: the API server, a log line and a pipeline would not all carry the
	// same text.
	errHeaderInvalid = errors.New("the header value is not valid")
	// errHeaderNotForwarded means the value of the header is not the one the
	// client details of the request carry, so that the value the extension
	// would check is not the value a pipeline forwards.
	errHeaderNotForwarded = errors.New("the header differs from the request metadata")
	// errHeaderNotInMetadata means the client details of the request are
	// populated but carry no value for the header, so the value the extension
	// read did not arrive as a header at all.
	errHeaderNotInMetadata = errors.New("the header is not in the request metadata")
)

// metadataCheck reports what stands between the value the extension read from
// the headers of a request for one header and the value a pipeline forwards
// for that header. It returns nil when the two cannot differ, and otherwise
// the reason they can: the request is then rejected rather than checked for a
// value a backend would not see.
//
// The two can differ because confighttp hands the extension the header map of
// the request itself and writes every name the receiver lists in
// auth::request_params into it from the URL query, while the client details of
// the request were cloned from the headers before that. A pipeline forwards
// from the client details, with token passthrough or with the headers setter.
// So there are two ways a request can be one the check cannot be made about:
//
//   - the client details carry another value for the header, or more than one:
//     errHeaderNotForwarded.
//   - the client details are populated but carry no value for the header, so
//     the value the extension read came from the URL query and not from a
//     header. Nothing of the request is forwarded for that header, but a
//     headers setter whose from_context has a default_value forwards that
//     default, which is not the value that was checked:
//     errHeaderNotInMetadata.
//
// Client details without a single key are read as those of a receiver that
// does not set include_metadata: nothing of the request is forwarded, and the
// request is handled by its headers alone. A request that carries no header
// field Go's HTTP server keeps in its header map looks the same to this check
// even with include_metadata on, and a chunked body needs none of those
// fields; metadataMisses says what that costs.
func metadataCheck(md client.Metadata, header, checked string) error {
	if !metadataAgrees(md, header, checked) {
		return errHeaderNotForwarded
	}
	if metadataMisses(md, header) {
		return errHeaderNotInMetadata
	}

	return nil
}

// metadataAgrees reports whether the client details of a request carry the
// value the extension read from the headers for one header.
//
// Metadata with more than one value is no agreement: which of them a pipeline
// forwards is not certain. Metadata with no value for the header is no
// disagreement; whether such a request can be checked at all is the question
// metadataMisses answers.
func metadataAgrees(md client.Metadata, header, checked string) bool {
	values := md.Get(header)
	if len(values) == 0 {
		return true
	}

	return len(values) == 1 && values[0] == checked
}

// metadataMisses reports whether the client details of a request are populated
// but carry no value for one header.
//
// Populated client details are those of a receiver with include_metadata: they
// were cloned from the headers of the request, so every header the request
// really carried is in them. That they have no value for a header the
// extension read means the value did not arrive as a header, and no pipeline
// forwards it.
//
// The other way round does not hold, and that is the known residual of this
// rule. A receiver with include_metadata builds the client details from the
// header map of Go's HTTP server, plus the Host, and that server does not keep
// every field the sender sent in that map: it removes Host, Transfer-Encoding
// and Trailer, among others. A request that carries no header field the server
// keeps therefore leaves the client details without a single key, and is then
// handled exactly like a request of a receiver without include_metadata: the
// value the URL query carried is checked and the request is let through,
// although a headers setter default would forward something else.
//
// Such a request can carry data, because a chunked body needs no field the
// server keeps: the OTLP receiver answers 415 without a Content-Type, and a
// Content-Type is a field the server keeps, but the zipkin and webhookevent
// receivers of this distribution take a body without one (measured against
// confighttp v0.163.0;
// TestQueryOnlyTokenOnAHeaderlessRequestIsTheKnownResidual pins it).
//
// The receiver's auth::request_params not naming these headers at all is what
// really keeps a value out of the URL query; the README says so.
func metadataMisses(md client.Metadata, header string) bool {
	if len(md.Get(header)) > 0 {
		return false
	}

	for range md.Keys() {
		// One key is enough: the client details were populated from the
		// request, and this header is not among them.
		return true
	}

	return false
}

// headerValues returns every value of every key of sources that equals name,
// ignoring case. Receivers normalize the keys of the metadata differently, so a
// header can arrive under any case variant of its name.
func headerValues(sources map[string][]string, name string) []string {
	var values []string
	for key, keyValues := range sources {
		if strings.EqualFold(key, name) {
			values = append(values, keyValues...)
		}
	}

	return values
}

// bearerToken returns the bearer token of a request and the header value it
// came from. The value is what a pipeline forwards and what metadataAgrees
// compares the client details against; the token alone is what is reviewed.
//
// The request must carry exactly one authorization value over all case
// variants of the key, with the scheme Bearer (in any case) and a single
// non-empty token. Anything else, a repeated header included, is not a usable
// token: a repeated header is rejected so that the reviewed token and a token
// forwarded to a backend cannot differ.
func bearerToken(sources map[string][]string) (token, value string, ok bool) {
	values := headerValues(sources, authorizationHeader)
	if len(values) != 1 {
		return "", "", false
	}

	scheme, token, found := strings.Cut(values[0], " ")
	if !found || !strings.EqualFold(scheme, bearerScheme) {
		return "", "", false
	}
	if token == "" || strings.ContainsAny(token, " \t") {
		return "", "", false
	}
	if len(token) > maxTokenBytes {
		return "", "", false
	}

	return token, values[0], true
}

// destinationValue returns the value of the header that names the destination
// of a request.
//
// The request must carry exactly one non-empty value over all case variants of
// the key. A value that holds a comma counts as repeated, because a proxy may
// join repeated headers into one value. The value is used as it is, without
// trimming, so that a pipeline can forward the same header to a backend.
func destinationValue(sources map[string][]string, header string) (string, error) {
	values := headerValues(sources, header)
	if len(values) > 1 {
		return "", errHeaderRepeated
	}
	if len(values) == 0 || values[0] == "" {
		return "", errHeaderMissing
	}
	if strings.Contains(values[0], ",") {
		return "", errHeaderRepeated
	}
	if !usableDestination(values[0]) {
		return "", errHeaderInvalid
	}

	return values[0], nil
}

// usableDestination reports whether a destination value is one the extension
// can carry through the whole request.
//
// A value that is not valid UTF-8 reaches the API server as another string,
// because the JSON of the review replaces the bytes it cannot encode, while
// the pipeline and a backend get the bytes as they arrived: the access check
// would then be about a value nobody else sees. A control character would be
// written into a log line as the sender chose it. A value longer than the
// longest name Kubernetes accepts can name no resource, and the log line of
// such a request would be cut.
func usableDestination(value string) bool {
	if len(value) > maxDestinationBytes || !utf8.ValidString(value) {
		return false
	}

	for _, char := range value {
		if char < 0x20 || char == 0x7f {
			return false
		}
	}

	return true
}

// destination is what the access check asks about: the namespace and the name
// of one request.
type destination struct {
	// attributes are the values the SubjectAccessReview asks about, fixed or
	// taken from a header.
	attributes accessAttributes
	// authorized holds only the values the sender named in a header. Those
	// become authorized.* attributes once the check allowed them; a fixed value
	// is the choice of the operator and no attribute.
	authorized accessAttributes
}

// destinationError says which configured header could not be read, so that the
// log line can name it. The header name comes from the configuration, never
// from the request.
type destinationError struct {
	header string
	err    error
}

func (e *destinationError) Error() string {
	return fmt.Sprintf("the destination header %q cannot be read: %s", e.header, e.err)
}

func (e *destinationError) Unwrap() error {
	return e.err
}

// newDestination reads the destination of a request from the configuration and,
// where the configuration asks for it, from the request headers. md are the
// client details of the request, which the value of every header is compared
// against.
//
// On an error it still returns what it had read by then, so that the rejection
// can be logged with the part of the destination that is known. A value that
// was refused is never part of it: the log line of such a rejection names the
// header and not the value.
func newDestination(
	cfg ResourceAttributesConfig,
	sources map[string][]string,
	md client.Metadata,
) (destination, error) {
	d := destination{attributes: accessAttributes{namespace: cfg.Namespace, name: cfg.Name}}

	if cfg.NamespaceFromHeader != "" {
		value, err := checkedDestination(sources, md, cfg.NamespaceFromHeader)
		if err != nil {
			return d, err
		}
		d.attributes.namespace, d.authorized.namespace = value, value
	}
	if cfg.NameFromHeader != "" {
		value, err := checkedDestination(sources, md, cfg.NameFromHeader)
		if err != nil {
			return d, err
		}
		d.attributes.name, d.authorized.name = value, value
	}

	return d, nil
}

// checkedDestination returns the value of one destination header, once it is a
// value the access check may be made about: a single value, usable as it is,
// and the one the client details of the request carry.
//
// Every check is made here, before the value is used: a value that reaches a
// SubjectAccessReview costs an API call, and a value that reaches the
// destination of a request is exposed to the pipeline.
func checkedDestination(
	sources map[string][]string,
	md client.Metadata,
	header string,
) (string, error) {
	value, err := destinationValue(sources, header)
	if err != nil {
		return "", &destinationError{header: header, err: err}
	}
	if err := metadataCheck(md, header, value); err != nil {
		return "", &destinationError{header: header, err: err}
	}

	return value, nil
}

// validHeaderName reports whether name is a usable HTTP field name: non-empty
// and made of token characters only. It refuses a name with a space, a control
// character or a separator, which no sender could deliver as a header.
func validHeaderName(name string) bool {
	if name == "" {
		return false
	}

	for _, char := range name {
		if !strings.ContainsRune(headerNameChars, char) {
			return false
		}
	}

	return true
}
