// SPDX-License-Identifier: Apache-2.0

package k8sauthextension // import "github.com/openshift/redhat-opentelemetry-collector/extension/k8sauthextension"

import (
	"crypto/sha256"
	"maps"
	"slices"
	"strings"

	"go.opentelemetry.io/collector/client"
	authenticationv1 "k8s.io/api/authentication/v1"
)

// The names of the attributes the extension exposes to the pipeline. subject
// and membership carry the names the OIDC extension uses, so that existing
// configurations carry over.
const (
	attrSubject            = "subject"
	attrMembership         = "membership"
	attrUID                = "uid"
	attrNamespaceName      = "k8s.namespace.name"
	attrServiceAccountName = "k8s.serviceaccount.name"
	attrPodName            = "k8s.pod.name"
	attrPodUID             = "k8s.pod.uid"
	attrNodeName           = "k8s.node.name"
	// The destination the access check allowed. These belong to one request,
	// not to the identity, and exist only when the sender named the destination
	// in a header.
	attrAuthorizedNamespace = "authorized.namespace"
	attrAuthorizedName      = "authorized.name"
)

// The keys the API server uses for the pod and node a bound service account
// token belongs to.
const (
	extraPodName  = "authentication.kubernetes.io/pod-name"
	extraPodUID   = "authentication.kubernetes.io/pod-uid"
	extraNodeName = "authentication.kubernetes.io/node-name"
)

// extraAttributes maps the attributes taken from the extra details of the user
// to the keys the API server returns them under.
var extraAttributes = map[string]string{
	attrPodName:  extraPodName,
	attrPodUID:   extraPodUID,
	attrNodeName: extraNodeName,
}

const (
	// serviceAccountPrefix starts the user name of every service account.
	serviceAccountPrefix = "system:serviceaccount:"
	// serviceAccountsGroup is the group the API server puts every service
	// account in. The name of a user is whatever an authenticator of the
	// cluster says it is, so a name that looks like a service account is no
	// service account without this group.
	serviceAccountsGroup = "system:serviceaccounts"
)

// identity is the authenticated user of a request and the attributes derived
// from it. An identity is shared between requests and may be cached, so it is
// never changed after newIdentity returns it.
type identity struct {
	// user is a deep copy of what the TokenReview returned.
	user authenticationv1.UserInfo
	// attributes holds a string or a []string per attribute name. Only
	// attributes that have a value are present.
	attributes map[string]any
	// names are the attribute names of attributes, sorted.
	names []string
	// fingerprint identifies the user over everything an access review asks
	// about it. It is a hash, so neither a user name nor a group can be read
	// back from a cache key that holds it.
	fingerprint [sha256.Size]byte
}

// newIdentity derives the attributes of the authenticated user. It deep-copies
// user, so that neither the caller nor the result can change the other.
func newIdentity(user authenticationv1.UserInfo) *identity {
	id := &identity{
		user:       *user.DeepCopy(),
		attributes: make(map[string]any),
	}

	id.attributes[attrSubject] = id.user.Username
	// The groups are always exposed, as an empty list when there are none.
	groups := make([]string, len(id.user.Groups))
	copy(groups, id.user.Groups)
	id.attributes[attrMembership] = groups

	if id.user.UID != "" {
		id.attributes[attrUID] = id.user.UID
	}
	// The namespace and the service account are derived only for a user that
	// is a service account of this cluster: the shape of the name and the group
	// the API server puts every service account in. Without both, a backend
	// that trusts these attributes would be told a namespace that the
	// authenticator of the user never spoke about.
	if namespace, name, ok := serviceAccountParts(id.user.Username); ok && id.isServiceAccount() {
		id.attributes[attrNamespaceName] = namespace
		id.attributes[attrServiceAccountName] = name
	}
	for attribute, key := range extraAttributes {
		if value := firstExtraValue(id.user.Extra, key); value != "" {
			id.attributes[attribute] = value
		}
	}

	id.names = make([]string, 0, len(id.attributes))
	for name := range id.attributes {
		id.names = append(id.names, name)
	}
	slices.Sort(id.names)

	id.fingerprint = identityFingerprint(id.user)

	return id
}

// isServiceAccount reports whether the API server authenticated the user as a
// service account of the cluster, which it says with the group of every
// service account.
func (i *identity) isServiceAccount() bool {
	return slices.Contains(i.user.Groups, serviceAccountsGroup)
}

// identityFingerprint hashes everything about a user that an access review asks
// the API server about: the name, the UID, the groups as they arrived and the
// extra details in a fixed order. Every part carries its length and every list
// its count, so that no two users can have the same fingerprint through a
// different split of the same text.
func identityFingerprint(user authenticationv1.UserInfo) [sha256.Size]byte {
	digest := sha256.New()
	digestParts(digest, user.Username, string(user.UID))

	digestCount(digest, len(user.Groups))
	digestParts(digest, user.Groups...)

	// The extra details arrive in a map, so they are hashed by sorted key.
	digestCount(digest, len(user.Extra))
	for _, key := range slices.Sorted(maps.Keys(user.Extra)) {
		digestParts(digest, key)
		digestCount(digest, len(user.Extra[key]))
		digestParts(digest, user.Extra[key]...)
	}

	// The digest is one hash long, so the conversion cannot fail.
	return [sha256.Size]byte(digest.Sum(nil))
}

// serviceAccountParts splits the user name of a service account into its
// namespace and name. It reports false for any other user name.
func serviceAccountParts(username string) (namespace, name string, ok bool) {
	rest, found := strings.CutPrefix(username, serviceAccountPrefix)
	if !found {
		return "", "", false
	}

	namespace, name, found = strings.Cut(rest, ":")
	if !found || namespace == "" || name == "" || strings.Contains(name, ":") {
		return "", "", false
	}

	return namespace, name, true
}

// firstExtraValue returns the first value of an extra key, or the empty string
// when the key has no value.
func firstExtraValue(extra map[string]authenticationv1.ExtraValue, key string) string {
	if values := extra[key]; len(values) > 0 {
		return values[0]
	}

	return ""
}

// authData exposes the identity of a request to the pipeline, for example to
// the resource processor and to OTTL.
type authData struct {
	id *identity
	// authorizedNamespace and authorizedName are the destination values the
	// access check allowed. They are set only when the sender named the
	// destination in a header, and they belong to this request: the identity is
	// shared between requests and carries neither.
	authorizedNamespace string
	authorizedName      string
}

var _ client.AuthData = (*authData)(nil)

// GetAttribute returns the value of an attribute as a string or, for
// membership, as a []string. It returns nil for an attribute that the request
// does not have. Lists are copied, so that a consumer cannot change the shared
// identity.
func (a *authData) GetAttribute(name string) any {
	switch name {
	case attrAuthorizedNamespace:
		return attributeValue(a.authorizedNamespace)
	case attrAuthorizedName:
		return attributeValue(a.authorizedName)
	}

	switch value := a.id.attributes[name].(type) {
	case string:
		return value
	case []string:
		values := make([]string, len(value))
		copy(values, value)
		return values
	default:
		return nil
	}
}

// GetAttributeNames returns the names of the attributes the request has, sorted.
func (a *authData) GetAttributeNames() []string {
	names := make([]string, 0, len(a.id.names)+2)
	names = append(names, a.id.names...)
	if a.authorizedNamespace != "" {
		names = append(names, attrAuthorizedNamespace)
	}
	if a.authorizedName != "" {
		names = append(names, attrAuthorizedName)
	}
	slices.Sort(names)

	return names
}

// attributeValue returns value as an attribute, or nil when it is not set. An
// empty value is no value: an empty destination header is already refused.
func attributeValue(value string) any {
	if value == "" {
		return nil
	}

	return value
}
