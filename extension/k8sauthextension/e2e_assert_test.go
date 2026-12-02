// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package k8sauthextension

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	corev1 "k8s.io/api/core/v1"
)

// authPrefix is what the gateway's resource processor puts in front of every
// identity attribute it copies from the context of a request.
const authPrefix = "auth."

// listSeparator is what the resource processor puts between the values of an
// identity attribute that is a list. It copies such an attribute as one string
// with the values joined (coreinternal/attraction), so the membership arrives
// as text rather than as a slice attribute.
const listSeparator = ";"

// assertIdentity compares the identity attributes of a resource the gateway
// accepted with what the Kubernetes API says: the service account whose token
// the sender presented, and the pod that token is bound to.
//
// auth.authorized.namespace is not checked here. It belongs to the access
// check, not to the identity, and the caller knows whether its gateway runs
// one.
func assertIdentity(t *testing.T, res pcommon.Resource, sa *corev1.ServiceAccount, pod *corev1.Pod) {
	t.Helper()

	for _, want := range []struct {
		attribute string
		value     string
	}{
		{attrSubject, serviceAccountPrefix + sa.Namespace + ":" + sa.Name},
		{attrUID, string(sa.UID)},
		{attrNamespaceName, sa.Namespace},
		{attrServiceAccountName, sa.Name},
		{attrPodName, pod.Name},
		{attrPodUID, string(pod.UID)},
		{attrNodeName, pod.Spec.NodeName},
	} {
		assert.Equalf(t, want.value, identityAttribute(t, res, want.attribute),
			"the gateway reported another %s%s than the Kubernetes API", authPrefix, want.attribute)
	}

	// The groups of a service account of this cluster: the group of every
	// service account, and the group of the service accounts of its namespace.
	membership := strings.Split(identityAttribute(t, res, attrMembership), listSeparator)
	assert.Containsf(t, membership, serviceAccountsGroup,
		"%s%s does not hold the group of every service account", authPrefix, attrMembership)
	assert.Containsf(t, membership, serviceAccountsGroup+":"+sa.Namespace,
		"%s%s does not hold the group of the service accounts of namespace %s",
		authPrefix, attrMembership, sa.Namespace)
}

// identityAttribute returns one identity attribute of a resource as text, and
// fails the test when the gateway did not report it at all. A value that is no
// string is returned as text as well, so that an attribute of an unexpected
// kind fails on what it holds rather than on being empty.
func identityAttribute(t *testing.T, res pcommon.Resource, attribute string) string {
	t.Helper()

	key := authPrefix + attribute
	value, found := res.Attributes().Get(key)
	if !assert.Truef(t, found, "the resource carries no %s: the gateway reported no %s", key, attribute) {
		return ""
	}

	return value.AsString()
}

// caseResources returns the resources of the spans of one case of one sender of
// one run that reached the sink. The test ID is part of the match, so a
// collector that a run which was cut short left behind cannot have its data
// taken for the data of this run.
func caseResources(sink *consumertest.TracesSink, testID, sender, caseName string) []pcommon.Resource {
	var resources []pcommon.Resource
	for _, traces := range sink.AllTraces() {
		for _, spans := range traces.ResourceSpans().All() {
			resource := spans.Resource()
			if stringAttribute(resource, testAttr) == testID &&
				stringAttribute(resource, senderAttr) == sender &&
				stringAttribute(resource, caseAttr) == caseName {
				resources = append(resources, resource)
			}
		}
	}

	return resources
}

// stringAttribute returns a resource attribute as a string, or the empty string when
// the resource does not carry it.
func stringAttribute(resource pcommon.Resource, name string) string {
	value, found := resource.Attributes().Get(name)
	if !found {
		return ""
	}

	return value.Str()
}

// The line a collector writes when an exporter gave data up, and the fields of
// it the tests read. The log of a sender is JSON, so the exporter is matched by
// its own field rather than by a substring of the line.
const (
	dropMessage       = "Exporting failed. Dropping data."
	logMessageKey     = "msg"
	logComponentIDKey = "otelcol.component.id"
	logErrorKey       = "error"
)

// dropErrors returns the distinct errors of the lines in which exporterID gave
// data up, in the order they first appear. A sender that keeps sending writes
// the same line once per attempt, and the errors end up in the message of a
// failed test.
func dropErrors(log, exporterID string) []string {
	var errors []string
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(log, "\n") {
		var entry map[string]any
		if json.Unmarshal([]byte(line), &entry) != nil {
			continue
		}
		if entry[logMessageKey] != dropMessage || entry[logComponentIDKey] != exporterID {
			continue
		}
		if text, ok := entry[logErrorKey].(string); ok && !seen[text] {
			seen[text] = true
			errors = append(errors, text)
		}
	}

	return errors
}

// dropped reports whether exporterID gave data up at all.
func dropped(log, exporterID string) bool {
	return len(dropErrors(log, exporterID)) > 0
}

// droppedWith reports whether exporterID gave data up with an error that holds
// wantError.
func droppedWith(log, exporterID, wantError string) bool {
	for _, text := range dropErrors(log, exporterID) {
		if strings.Contains(text, wantError) {
			return true
		}
	}

	return false
}
