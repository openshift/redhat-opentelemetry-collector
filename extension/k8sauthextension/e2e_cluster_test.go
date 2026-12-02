// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package k8sauthextension

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"text/template"
	"time"

	xk8stest "github.com/open-telemetry/opentelemetry-collector-contrib/pkg/xk8stest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/serializer/yaml"
)

// createCollector creates the objects of one collector and waits for its pods.
func (e *env) createCollector(t *testing.T, dir string, values map[string]string) {
	t.Helper()

	objs := e.createFromDir(t, dir, values)
	namespace, podLabels := deploymentPods(t, dir, objs)
	xk8stest.WaitForCollectorToStart(t, e.client, namespace, podLabels)
}

// createFromDir templates and creates one object per manifest file of a
// directory, removes them again at the end of the test, and returns the objects
// the API server made of them. Subdirectories are left alone, so that a
// directory can hold the manifests of a test and the directories of its
// collectors side by side.
//
// The objects are created in the order of their file names, so a manifest that
// needs another one to exist already is named to sort behind it. That matters
// only for an object the API server refuses outright: the pods of a Deployment
// are made by a controller that keeps trying, a pod of its own is not.
func (e *env) createFromDir(t *testing.T, dir string, values map[string]string) []*unstructured.Unstructured {
	t.Helper()

	entries, err := os.ReadDir(dir)
	require.NoErrorf(t, err, "failed to read the manifest directory %s", dir)

	objs := make([]*unstructured.Unstructured, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		path := filepath.Join(dir, entry.Name())
		manifest := e.render(t, path, values)
		obj := decodeManifest(t, path, manifest)
		// The deletion is registered before the object is created: a later
		// manifest, or the wait for the pods, can fail, and what reached the
		// cluster has to go either way.
		t.Cleanup(func() {
			assert.NoErrorf(t, xk8stest.DeleteObject(e.client, obj),
				"failed to delete the %s %s of manifest %s", obj.GetKind(), obj.GetName(), path)
		})

		created, err := xk8stest.CreateObject(e.client, manifest)
		require.NoErrorf(t, err, "failed to create the object of manifest %s", path)
		objs = append(objs, created)
	}

	return objs
}

// render templates one manifest. The values of the template are never part of
// an error message: one of them can be a key or a token.
func (e *env) render(t *testing.T, path string, values map[string]string) []byte {
	t.Helper()

	tmpl, err := template.New(filepath.Base(path)).Option("missingkey=error").ParseFiles(path)
	require.NoErrorf(t, err, "failed to parse the manifest %s", path)

	all := map[string]string{
		"TestID":            e.testID,
		"Image":             e.image,
		"TelemetrygenImage": telemetrygenImage,
		"HostEndpoint":      e.host,
	}
	maps.Copy(all, values)

	manifest := &bytes.Buffer{}
	require.NoErrorf(t, tmpl.Execute(manifest, all), "failed to template the manifest %s", path)

	return manifest.Bytes()
}

// decodeManifest reads a manifest as an object, without creating it. The object
// carries what a deletion needs: kind, name and namespace.
func decodeManifest(t *testing.T, path string, manifest []byte) *unstructured.Unstructured {
	t.Helper()

	obj := &unstructured.Unstructured{}
	_, _, err := yaml.NewDecodingSerializer(unstructured.UnstructuredJSONScheme).Decode(manifest, nil, obj)
	require.NoErrorf(t, err, "failed to decode the manifest %s", path)
	// Without the label a leftover of a run that was cut short cannot be found.
	require.Equalf(t, partOfValue, obj.GetLabels()[partOfLabel],
		"the object of manifest %s does not carry the label %s", path, partOfLabel)

	return obj
}

// deploymentPods returns the namespace and the pod labels of the Deployment of
// a collector directory.
func deploymentPods(t *testing.T, dir string, objs []*unstructured.Unstructured) (string, map[string]any) {
	t.Helper()

	for _, obj := range objs {
		if obj.GetKind() != "Deployment" {
			continue
		}

		podLabels, found, err := unstructured.NestedMap(obj.Object, "spec", "selector", "matchLabels")
		require.NoErrorf(t, err, "failed to read the pod labels of the Deployment %s", obj.GetName())
		require.Truef(t, found, "the Deployment %s has no spec.selector.matchLabels", obj.GetName())

		return obj.GetNamespace(), podLabels
	}

	require.FailNowf(t, "no Deployment", "the manifest directory %s holds no Deployment", dir)

	return "", nil
}

// collectorLog returns the log of the collector container of the first pod the
// selector matches. It reports an error instead of failing the test, so that it
// can be called while a test waits for something to appear in the log.
func (e *env) collectorLog(ctx context.Context, namespace, selector string) (string, error) {
	pods := e.clientset.CoreV1().Pods(namespace)

	list, err := pods.List(ctx, metav1.ListOptions{LabelSelector: selector})
	if err != nil {
		return "", fmt.Errorf("failed to list the pods of %s in namespace %s: %w", selector, namespace, err)
	}
	if len(list.Items) == 0 {
		return "", fmt.Errorf("no pod of %s in namespace %s", selector, namespace)
	}

	name := list.Items[0].Name
	stream, err := pods.GetLogs(name, &corev1.PodLogOptions{Container: collectorContainer}).Stream(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to read the log of %s/%s: %w", namespace, name, err)
	}
	defer stream.Close()

	log, err := io.ReadAll(stream)
	if err != nil {
		return "", fmt.Errorf("failed to read the log of %s/%s: %w", namespace, name, err)
	}

	return string(log), nil
}

// How long the helpers that watch a pod wait.
const (
	// podStartTimeout bounds the wait for a pod that is not a collector. The
	// collectors are waited for by xk8stest, which has a timeout of its own.
	podStartTimeout = 2 * time.Minute
	// podDeleteTimeout bounds the wait for a deleted pod to be gone from the
	// API server.
	podDeleteTimeout = time.Minute
	// podPoll is how often those waits ask the API server.
	podPoll = time.Second
)

// tokenLifetimeSeconds is how long a token the test asks for is valid. The test
// is over long before that; the lifetime only has to outlast it.
const tokenLifetimeSeconds = int64(3600)

// podBoundToken returns a token of a service account that is bound to a pod,
// which is the same kind of token the kubelet puts into a pod of its own. It is
// asked for without an audience, so the API server reviews it against its own
// audience, as the gateway's default receivers do.
//
// The token is a credential of the cluster: it is never part of an error
// message, and the caller keeps it out of the test output as well.
func (e *env) podBoundToken(t *testing.T, namespace, serviceAccount, podName string) string {
	t.Helper()

	// The reference carries the UID as well, so a token cannot outlive the pod
	// it was asked for and stay valid for the next pod of that name.
	pod, err := e.clientset.CoreV1().Pods(namespace).Get(t.Context(), podName, metav1.GetOptions{})
	require.NoErrorf(t, err, "failed to read the pod %s/%s a token should be bound to", namespace, podName)

	expiration := tokenLifetimeSeconds
	request := &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{
			ExpirationSeconds: &expiration,
			BoundObjectRef: &authenticationv1.BoundObjectReference{
				Kind: "Pod",
				Name: pod.Name,
				UID:  pod.UID,
			},
		},
	}
	review, err := e.clientset.CoreV1().ServiceAccounts(namespace).
		CreateToken(t.Context(), serviceAccount, request, metav1.CreateOptions{})
	require.NoErrorf(t, err, "failed to ask for a token of the service account %s/%s bound to the pod %s",
		namespace, serviceAccount, podName)

	return review.Status.Token
}

// waitPodRunning waits until a pod runs on a node and returns it.
//
// The node matters beyond the pod being up: the node a pod runs on is part of
// what a token bound to that pod carries, so the pod has to be scheduled before
// such a token is asked for.
func (e *env) waitPodRunning(t *testing.T, namespace, name string) *corev1.Pod {
	t.Helper()

	var pod *corev1.Pod
	require.EventuallyWithTf(t, func(ct *assert.CollectT) {
		current, err := e.clientset.CoreV1().Pods(namespace).Get(t.Context(), name, metav1.GetOptions{})
		if !assert.NoErrorf(ct, err, "failed to read the pod %s/%s", namespace, name) {
			return
		}
		if !assert.Equalf(ct, corev1.PodRunning, current.Status.Phase,
			"the pod %s/%s is %s", namespace, name, current.Status.Phase) {
			return
		}
		if !assert.NotEmptyf(ct, current.Spec.NodeName,
			"the pod %s/%s runs on no node", namespace, name) {
			return
		}
		pod = current
	}, podStartTimeout, podPoll, "the pod %s/%s did not start", namespace, name)

	return pod
}

// senderPod returns the one pod a selector matches. More than one would make
// the pod the identity attributes are compared with, and the pod the log is
// read from, two different pods.
func (e *env) senderPod(t *testing.T, namespace, selector string) *corev1.Pod {
	t.Helper()

	list, err := e.clientset.CoreV1().Pods(namespace).List(t.Context(),
		metav1.ListOptions{LabelSelector: selector})
	require.NoErrorf(t, err, "failed to list the pods of %s in namespace %s", selector, namespace)
	require.Lenf(t, list.Items, 1, "expected one pod of %s in namespace %s", selector, namespace)

	return &list.Items[0]
}

// serviceAccount returns a service account, whose UID and name are what the
// identity attributes of its token are compared with.
func (e *env) serviceAccount(t *testing.T, namespace, name string) *corev1.ServiceAccount {
	t.Helper()

	account, err := e.clientset.CoreV1().ServiceAccounts(namespace).Get(t.Context(), name, metav1.GetOptions{})
	require.NoErrorf(t, err, "failed to read the service account %s/%s", namespace, name)

	return account
}

// deletePodAndWait deletes a pod and waits until the API server has it no more.
// A token bound to a pod stays valid while the pod object is still there, even
// with a deletion timestamp on it, so the wait is what makes the moment the
// token stopped being valid known.
func (e *env) deletePodAndWait(t *testing.T, namespace, name string) {
	t.Helper()

	pods := e.clientset.CoreV1().Pods(namespace)

	require.NoErrorf(t, pods.Delete(t.Context(), name, metav1.DeleteOptions{}),
		"failed to delete the pod %s/%s", namespace, name)
	require.EventuallyWithTf(t, func(ct *assert.CollectT) {
		_, err := pods.Get(t.Context(), name, metav1.GetOptions{})
		assert.Truef(ct, apierrors.IsNotFound(err),
			"the pod %s/%s is still known to the API server (%v)", namespace, name, err)
	}, podDeleteTimeout, podPoll, "the pod %s/%s was not gone in time", namespace, name)
}
