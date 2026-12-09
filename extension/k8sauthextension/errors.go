// SPDX-License-Identifier: Apache-2.0

package k8sauthextension // import "github.com/openshift/redhat-opentelemetry-collector/extension/k8sauthextension"

import (
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// statusError is the error a sender gets for one rejection case: a gRPC
// status with a fixed code and a fixed, short text. The collector's gRPC
// server turns it into that status for a gRPC sender; its HTTP server writes
// Error() with a fixed HTTP status, so Error() returns the fixed text alone,
// never the "rpc error: code = ... desc = ..." text of a bare gRPC status
// error.
//
// *status.Status is immutable from the outside: none of its exported methods
// changes the value the pointer refers to (WithDetails, for example, returns
// a new *status.Status rather than changing the one it is called on). So
// every statusError may hand the same *status.Status out of GRPCStatus
// without risking that a caller changes the status a sender error shares.
type statusError struct {
	s *status.Status
}

// newSenderError returns the fixed error a sender gets for one rejection
// case: code and text, with no details.
func newSenderError(code codes.Code, text string) *statusError {
	return &statusError{s: status.New(code, text)}
}

// Error returns the fixed text of the case, and nothing else.
func (e *statusError) Error() string {
	return e.s.Message()
}

// GRPCStatus returns the gRPC status of the case.
func (e *statusError) GRPCStatus() *status.Status {
	return e.s
}

// The errors a sender gets. Their text is short and fixed: what the API server
// said goes to the collector log only. Each one carries the gRPC status code
// that tells its case apart, so a gRPC sender can tell a bad token, a denied
// access check, a bad destination header and an unavailable check apart
// without parsing the text.
var (
	// errUnauthenticated means the request carried no usable token, or a token
	// the API server did not accept.
	errUnauthenticated = newSenderError(codes.Unauthenticated, "authentication failed")
	// errUnavailable means the token or the access could not be checked. The
	// extension fails closed and rejects the request.
	errUnavailable = newSenderError(codes.Unavailable, "authentication service unavailable")
	// errDenied means Kubernetes RBAC does not allow the authenticated user to
	// write to the destination of the request.
	errDenied = newSenderError(codes.PermissionDenied, "access denied")
	// errDestinationMissing means the request did not name the destination the
	// access check asks about.
	errDestinationMissing = newSenderError(codes.InvalidArgument, "destination header is missing")
	// errDestinationRepeated means the request named the destination more than
	// once, so which value was checked would not be certain.
	errDestinationRepeated = newSenderError(codes.InvalidArgument, "destination header is repeated")
	// errDestinationInvalid means the request named a destination the
	// extension does not use: a value the API server, a log line and a
	// pipeline would not all carry the same way.
	errDestinationInvalid = newSenderError(codes.InvalidArgument, "destination header is not valid")
	// errLimited means the extension did not ask the API server, because the
	// limit of reviews is reached. Its code and text are those of errUnavailable
	// on purpose: a sender must not be able to tell a limit it ran into from an
	// API server that cannot be reached.
	errLimited = newSenderError(codes.Unavailable, "authentication service unavailable")
)
