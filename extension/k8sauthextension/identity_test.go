// SPDX-License-Identifier: Apache-2.0

package k8sauthextension

import (
	"testing"

	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
)

func TestIdentityAttributes(t *testing.T) {
	t.Parallel()

	t.Run("service account with pod and node details", func(t *testing.T) {
		t.Parallel()

		a := &authData{id: newIdentity(authenticationv1.UserInfo{
			Username: "system:serviceaccount:team-a:agent",
			UID:      "11111111-2222-3333-4444-555555555555",
			Groups:   []string{"system:serviceaccounts", "system:authenticated"},
			Extra: map[string]authenticationv1.ExtraValue{
				"authentication.kubernetes.io/pod-name": {"agent-0"},
				"authentication.kubernetes.io/pod-uid":  {"66666666-7777-8888-9999-000000000000"},
				"authentication.kubernetes.io/node-name": {
					"worker-1",
					"worker-2",
				},
			},
		})}

		require.ElementsMatch(t, []string{
			"subject",
			"membership",
			"uid",
			"k8s.namespace.name",
			"k8s.serviceaccount.name",
			"k8s.pod.name",
			"k8s.pod.uid",
			"k8s.node.name",
		}, a.GetAttributeNames())

		require.Equal(t, "system:serviceaccount:team-a:agent", a.GetAttribute("subject"))
		require.Equal(t, []string{"system:serviceaccounts", "system:authenticated"}, a.GetAttribute("membership"))
		require.Equal(t, "11111111-2222-3333-4444-555555555555", a.GetAttribute("uid"))
		require.Equal(t, "team-a", a.GetAttribute("k8s.namespace.name"))
		require.Equal(t, "agent", a.GetAttribute("k8s.serviceaccount.name"))
		require.Equal(t, "agent-0", a.GetAttribute("k8s.pod.name"))
		require.Equal(t, "66666666-7777-8888-9999-000000000000", a.GetAttribute("k8s.pod.uid"))
		require.Equal(t, "worker-1", a.GetAttribute("k8s.node.name"), "the first value of the extra key is used")
	})

	t.Run("service account without pod and node details", func(t *testing.T) {
		t.Parallel()

		a := &authData{id: newIdentity(authenticationv1.UserInfo{
			Username: "system:serviceaccount:team-a:agent",
			UID:      "11111111-2222-3333-4444-555555555555",
			Groups:   []string{"system:serviceaccounts"},
		})}

		require.ElementsMatch(t, []string{
			"subject",
			"membership",
			"uid",
			"k8s.namespace.name",
			"k8s.serviceaccount.name",
		}, a.GetAttributeNames())

		require.Nil(t, a.GetAttribute("k8s.pod.name"))
		require.Nil(t, a.GetAttribute("k8s.pod.uid"))
		require.Nil(t, a.GetAttribute("k8s.node.name"))
	})

	t.Run("empty extra values are absent", func(t *testing.T) {
		t.Parallel()

		a := &authData{id: newIdentity(authenticationv1.UserInfo{
			Username: "system:serviceaccount:team-a:agent",
			Groups:   []string{"system:serviceaccounts"},
			Extra: map[string]authenticationv1.ExtraValue{
				"authentication.kubernetes.io/pod-name": {},
				"authentication.kubernetes.io/pod-uid":  {""},
			},
		})}

		require.NotContains(t, a.GetAttributeNames(), "k8s.pod.name")
		require.NotContains(t, a.GetAttributeNames(), "k8s.pod.uid")
	})

	t.Run("user that is not a service account", func(t *testing.T) {
		t.Parallel()

		a := &authData{id: newIdentity(authenticationv1.UserInfo{
			Username: "alice",
			UID:      "abc",
			Groups:   []string{"developers"},
		})}

		require.ElementsMatch(t, []string{"subject", "membership", "uid"}, a.GetAttributeNames())
		require.Equal(t, "alice", a.GetAttribute("subject"))
		require.Nil(t, a.GetAttribute("k8s.namespace.name"))
		require.Nil(t, a.GetAttribute("k8s.serviceaccount.name"))
	})

	t.Run("malformed service account user names", func(t *testing.T) {
		t.Parallel()

		for _, username := range []string{
			"system:serviceaccount:team-a",
			"system:serviceaccount::agent",
			"system:serviceaccount:team-a:",
			"system:serviceaccount:team-a:agent:extra",
			"system:serviceaccount:",
		} {
			// The group of a service account is there: the shape of the name
			// alone decides, and these names have none the extension uses.
			a := &authData{id: newIdentity(authenticationv1.UserInfo{
				Username: username,
				Groups:   []string{"system:serviceaccounts"},
			})}
			require.Nil(t, a.GetAttribute("k8s.namespace.name"), username)
			require.Nil(t, a.GetAttribute("k8s.serviceaccount.name"), username)
		}
	})

	// Only the API server can put a user in system:serviceaccounts, while the
	// name of a user is what an authenticator of the cluster says it is. A name
	// that merely looks like a service account must not become the namespace
	// and the service account of a request, which Kubernetes RBAC or a backend
	// would then be asked about.
	t.Run("a service account name without the group of a service account", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name    string
			groups  []string
			present bool
		}{
			{
				name:    "the group of a service account",
				groups:  []string{"system:serviceaccounts", "system:serviceaccounts:team-a"},
				present: true,
			},
			{
				name:    "the group alone",
				groups:  []string{"system:serviceaccounts"},
				present: true,
			},
			{name: "no group at all"},
			{name: "another group", groups: []string{"developers"}},
			{
				name:   "the group of one namespace without the group of every service account",
				groups: []string{"system:serviceaccounts:team-a"},
			},
			{
				name:   "a group that only starts like it",
				groups: []string{"system:serviceaccountsx"},
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				a := &authData{id: newIdentity(authenticationv1.UserInfo{
					Username: "system:serviceaccount:team-a:agent",
					Groups:   tt.groups,
				})}

				if tt.present {
					require.Equal(t, "team-a", a.GetAttribute("k8s.namespace.name"))
					require.Equal(t, "agent", a.GetAttribute("k8s.serviceaccount.name"))
				} else {
					require.Nil(t, a.GetAttribute("k8s.namespace.name"))
					require.Nil(t, a.GetAttribute("k8s.serviceaccount.name"))
					require.NotContains(t, a.GetAttributeNames(), "k8s.namespace.name")
					require.NotContains(t, a.GetAttributeNames(), "k8s.serviceaccount.name")
				}

				require.Equal(t, "system:serviceaccount:team-a:agent", a.GetAttribute("subject"),
					"the name of the user is exposed either way")
				require.Equal(t, tt.groups, groupsOf(t, a), "and so are its groups")
			})
		}
	})

	t.Run("empty uid is absent", func(t *testing.T) {
		t.Parallel()

		a := &authData{id: newIdentity(authenticationv1.UserInfo{Username: "alice"})}

		require.NotContains(t, a.GetAttributeNames(), "uid")
		require.Nil(t, a.GetAttribute("uid"))
	})

	t.Run("membership is always present", func(t *testing.T) {
		t.Parallel()

		a := &authData{id: newIdentity(authenticationv1.UserInfo{Username: "alice"})}

		require.Contains(t, a.GetAttributeNames(), "membership")
		require.Equal(t, []string{}, a.GetAttribute("membership"))
	})

	t.Run("unknown attributes", func(t *testing.T) {
		t.Parallel()

		a := &authData{id: newIdentity(authenticationv1.UserInfo{Username: "alice"})}

		require.Nil(t, a.GetAttribute("raw"))
		require.Nil(t, a.GetAttribute("token"))
		require.Nil(t, a.GetAttribute(""))
	})
}

// groupsOf returns the membership attribute of a request, or nil when the user
// has no group at all.
func groupsOf(t *testing.T, a *authData) []string {
	t.Helper()

	groups, ok := a.GetAttribute("membership").([]string)
	require.True(t, ok, "membership is a list of strings")
	if len(groups) == 0 {
		return nil
	}

	return groups
}

func TestAuthorizedAttributes(t *testing.T) {
	t.Parallel()

	newData := func(namespace, name string) *authData {
		return &authData{
			id:                  newIdentity(authenticationv1.UserInfo{Username: "alice"}),
			authorizedNamespace: namespace,
			authorizedName:      name,
		}
	}

	t.Run("absent without an access check", func(t *testing.T) {
		t.Parallel()

		a := newData("", "")

		require.Equal(t, []string{"membership", "subject"}, a.GetAttributeNames())
		require.Nil(t, a.GetAttribute("authorized.namespace"))
		require.Nil(t, a.GetAttribute("authorized.name"))
	})

	t.Run("only the namespace", func(t *testing.T) {
		t.Parallel()

		a := newData("team-a", "")

		require.Equal(t, []string{"authorized.namespace", "membership", "subject"}, a.GetAttributeNames(),
			"the names are sorted")
		require.Equal(t, "team-a", a.GetAttribute("authorized.namespace"))
		require.Nil(t, a.GetAttribute("authorized.name"))
	})

	t.Run("only the name", func(t *testing.T) {
		t.Parallel()

		a := newData("", "gateway")

		require.Equal(t, []string{"authorized.name", "membership", "subject"}, a.GetAttributeNames())
		require.Equal(t, "gateway", a.GetAttribute("authorized.name"))
		require.Nil(t, a.GetAttribute("authorized.namespace"))
	})

	t.Run("both", func(t *testing.T) {
		t.Parallel()

		a := newData("team-a", "gateway")

		require.Equal(t, []string{"authorized.name", "authorized.namespace", "membership", "subject"},
			a.GetAttributeNames())
		require.Equal(t, "team-a", a.GetAttribute("authorized.namespace"))
		require.Equal(t, "gateway", a.GetAttribute("authorized.name"))
	})

	t.Run("the shared identity does not carry them", func(t *testing.T) {
		t.Parallel()

		id := newIdentity(authenticationv1.UserInfo{Username: "alice"})
		withDestination := &authData{id: id, authorizedNamespace: "team-a"}
		require.Equal(t, "team-a", withDestination.GetAttribute("authorized.namespace"))

		// A second request sharing the identity has its own destination.
		require.Nil(t, (&authData{id: id}).GetAttribute("authorized.namespace"))
		require.Equal(t, []string{"membership", "subject"}, (&authData{id: id}).GetAttributeNames())
	})
}

func TestIdentityIsImmutable(t *testing.T) {
	t.Parallel()

	user := authenticationv1.UserInfo{
		Username: "system:serviceaccount:team-a:agent",
		Groups:   []string{"system:serviceaccounts"},
		Extra: map[string]authenticationv1.ExtraValue{
			"authentication.kubernetes.io/pod-name": {"agent-0"},
		},
	}
	a := &authData{id: newIdentity(user)}

	// Changing what the caller passed in must not change the identity.
	user.Groups[0] = "changed"
	user.Extra["authentication.kubernetes.io/pod-name"][0] = "changed"
	user.Extra["authentication.kubernetes.io/node-name"] = authenticationv1.ExtraValue{"worker-1"}

	require.Equal(t, []string{"system:serviceaccounts"}, a.GetAttribute("membership"))
	require.Equal(t, "agent-0", a.GetAttribute("k8s.pod.name"))
	require.Nil(t, a.GetAttribute("k8s.node.name"))

	// Changing what GetAttribute returned must not change the next call.
	groups, ok := a.GetAttribute("membership").([]string)
	require.True(t, ok)
	groups[0] = "changed"
	require.Equal(t, []string{"system:serviceaccounts"}, a.GetAttribute("membership"))

	// The same holds for the attribute names.
	names := a.GetAttributeNames()
	names[0] = "changed"
	require.NotContains(t, a.GetAttributeNames(), "changed")
}
