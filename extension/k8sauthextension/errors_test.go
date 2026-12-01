// SPDX-License-Identifier: Apache-2.0

package k8sauthextension

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// grpcStatusError is what errors.AsType looks for in TestStatusErrorShape: an
// error that also carries a gRPC status. errors.AsType requires its type
// argument to satisfy the error interface, so the status method alone is not
// enough.
type grpcStatusError interface {
	error
	GRPCStatus() *status.Status
}

// TestStatusErrorShape pins the shape every sender error has: errors.AsType
// finds its status whether the error is bare or wrapped, Error() is the fixed
// text alone, never the "rpc error: ..." text of a bare gRPC status error,
// and errLimited and errUnavailable are two distinct values that happen to
// share a code and a text.
func TestStatusErrorShape(t *testing.T) {
	t.Parallel()

	t.Run("errors.AsType finds the status on the bare error", func(t *testing.T) {
		t.Parallel()

		found, ok := errors.AsType[grpcStatusError](error(errDenied))
		require.True(t, ok)
		require.Equal(t, codes.PermissionDenied, found.GRPCStatus().Code())
	})

	t.Run("errors.AsType finds the status on a wrapped error", func(t *testing.T) {
		t.Parallel()

		wrapped := fmt.Errorf("authorize: %w", errDenied)
		found, ok := errors.AsType[grpcStatusError](wrapped)
		require.True(t, ok)
		require.Equal(t, codes.PermissionDenied, found.GRPCStatus().Code())
		require.Equal(t, "access denied", found.Error(), "the wrapper's text is not what GRPCStatus belongs to")
	})

	t.Run("Error has no rpc error prefix", func(t *testing.T) {
		t.Parallel()

		for _, err := range []*statusError{
			errUnauthenticated, errUnavailable, errDenied,
			errDestinationMissing, errDestinationRepeated, errDestinationInvalid, errLimited,
		} {
			require.NotContains(t, err.Error(), "rpc error", "err %q", err.Error())
			require.NotContains(t, err.Error(), "code =", "err %q", err.Error())
		}
	})

	t.Run("GRPCStatus carries no details", func(t *testing.T) {
		t.Parallel()

		require.Empty(t, errDenied.GRPCStatus().Details())
	})

	t.Run("errLimited and errUnavailable are different values with the same code and text", func(t *testing.T) {
		t.Parallel()

		require.NotSame(t, errUnavailable, errLimited)
		require.Equal(t, errUnavailable.GRPCStatus().Code(), errLimited.GRPCStatus().Code())
		require.Equal(t, errUnavailable.Error(), errLimited.Error())
	})
}
