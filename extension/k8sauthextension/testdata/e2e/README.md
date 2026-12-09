# End-to-end tests of the k8s_auth extension

These tests run the extension on a real Kubernetes cluster. A gateway collector
with `k8s_auth` receivers runs in the cluster. Sender collectors send traces to
it, each with a different token. The test reads what the gateway accepted and
what the senders could not send, and compares it with the Kubernetes API.

There is no CI job for these tests. They are run by hand, for example before a
release. This file says how.

## What the tests cover

There are two tests. Each one creates its own namespaces, runs its own
collectors and removes everything again when its run ends by itself.

### TestE2EAuthentication

The gateway has two pairs of receivers, gRPC and HTTP. The first pair accepts a
token of the API server's own audience. The second pair accepts only a token
for the audience `k8sauth-e2e-gateway`.

| Case | Token the sender presents | Expected |
|---|---|---|
| `otlp/default`, `otlphttp/default` | the sender pod's own token | accepted |
| `otlp/audience`, `otlphttp/audience` | a token of the sender pod for the gateway's audience, on the audience receivers | accepted |
| `otlp/holder` | a token bound to a second pod, the holder | accepted while that pod runs, rejected after it is deleted |
| `otlp/no-token`, `otlphttp/no-token` | none | rejected |
| `otlp/invalid-token`, `otlphttp/invalid-token` | a fixed string that is no token | rejected |
| `otlp/audience-token-on-default`, `otlphttp/audience-token-on-default` | the gateway's audience token on the default receivers | rejected |
| `otlp/default-token-on-audience`, `otlphttp/default-token-on-audience` | the API server's audience token on the audience receivers | rejected |

For every accepted case the test compares the identity the gateway reported
with the Kubernetes API: the subject, the group membership, the UID, the
namespace, the service account name, and the pod name, pod UID and node name of
the pod the token is bound to. For every rejected case the error must say
`authentication failed`, with the code `Unauthenticated` over gRPC and the
status 401 over HTTP.

### TestE2EAuthorization

The gateway has three kinds of receivers: one that asks Kubernetes whether the
sender may write to one fixed namespace, one that asks about the namespace the
sender named in the `x-tenant` header, and one that only checks the token.

Two senders run. Both have a good token. Only the service account of the sender
`allowed` has a RoleBinding in the `team-a` namespace; the sender `denied` has
none. Nobody has one in the `team-b` namespace. ("team-a" and "team-b" are
short for the real names, which carry the test ID, as in
`k8sauth-team-a-<id>`.)

| Case | Sender | Expected |
|---|---|---|
| `otlp/fixed`, `otlphttp/fixed` | `allowed` | accepted |
| `otlp/tenant-a`, `otlphttp/tenant-a` | `allowed` | accepted, and the gateway reports `team-a` as the destination it allowed |
| `otlp/authn-only` | `allowed` | accepted |
| `otlp/tenant-b`, `otlphttp/tenant-b` | `allowed` | rejected |
| `otlp/authn-only` | `denied` | accepted: the token is good, and this receiver runs no access check |
| `otlp/fixed`, `otlphttp/fixed` | `denied` | rejected |
| `otlp/tenant-a`, `otlphttp/tenant-a` | `denied` | rejected |
| `otlp/tenant-b`, `otlphttp/tenant-b` | `denied` | rejected |

For every rejected case the error must say `access denied`, with the code
`PermissionDenied` over gRPC and the status 401 over HTTP.

## What you need

- `kind`, and a container runtime for it: Docker or Podman.
- `kubectl`. A `kubectl` more than one minor version newer than the cluster
  still works here; it only prints a warning about the version difference.
- Go, as the `go.mod` of the extension asks for:
  `extension/k8sauthextension/go.mod`. The root of the repository has no
  `go.mod`.
- A collector image to test. It needs the `k8s_auth` extension and must match
  the architecture of the kind node. The manifests also use the `health_check`
  and `bearertokenauth` extensions, the `resource` processor and the `otlp` and
  `otlphttp` exporters, so the image needs those as well. For a release check,
  use the release candidate image.
- The cluster pulls two more images by itself:
  `ghcr.io/open-telemetry/opentelemetry-collector-contrib/telemetrygen:v0.163.0`
  for the sender pods and `registry.k8s.io/pause:3.10` for the holder pod. A
  node that cannot reach those registries needs them loaded the same way as the
  collector image, which is step 4 below.
- Port 4317 free on the machine that runs the test. The test listens there for
  what the gateway accepted. If something else holds the port, the test says so
  right at the start.
- The machine that runs the test must be reachable from a pod of the cluster.
  On macOS, and on Linux with Docker, the test finds the address by itself. See
  `K8SAUTH_E2E_HOST` below for other cases.

To build an image from this repository instead of using a released one, three
things are needed:

- a full clone of the repository, not a `git worktree` of one: the Go build
  inside the image needs a real `.git` directory;
- its submodule checked out, with `git submodule update --init`;
- a login to `registry.redhat.io`, which holds the base images.

Then build `Dockerfile.art` from the root of the clone and give the image the
name you will use below:

```
podman build -f Dockerfile.art -t localhost/k8sauth/otelcol:e2e .
```

## Settings

| Variable | Default | Use |
|---|---|---|
| `K8SAUTH_E2E_KUBECONFIG` | `/tmp/kube-config-otelcol-e2e-testing` | the cluster to test on |
| `K8SAUTH_E2E_IMAGE` | `otelcontribcol:latest` | the collector image to test |
| `K8SAUTH_E2E_HOST` | found by the test | the address of the machine that runs the test, as a pod of the cluster sees it |

The defaults are the ones contrib's e2e workflow uses.

The plain `KUBECONFIG` variable is not read, on purpose. The tests create
cluster-wide RBAC objects, so they must never land on a real cluster because a
shell happened to point there.

`K8SAUTH_E2E_HOST`: on macOS and on Linux with Docker the test finds the
address on its own. Anywhere else, set it to an address at which a pod of the
cluster reaches the machine that runs the test.

## The run

### 1. Set the values of this run

All commands below use these variables. Set them once in your shell. A new
terminal does not have them, so set them again there.

```
CLUSTER=k8sauth-e2e
KUBECONFIG_FILE=/tmp/kube-config-otelcol-e2e-testing
NODE_IMAGE=kindest/node:v1.35.0
IMAGE=localhost/k8sauth/otelcol:e2e
IMAGE_ARCHIVE=/tmp/k8sauth-e2e-image.tar
```

`IMAGE` is the name of the image under test: put in the name of your own image,
the one you built above or the release candidate. An image built with Podman
carries a `localhost/` prefix, as the example does; with Docker an image has no
such prefix.

Every command below writes its variables as `"${NAME:?}"`, so the command stops
with an error when one of them is not set. That matters: an empty
`--kubeconfig` sends `kubectl` to the cluster of `~/.kube/config`, and an empty
`--name` makes `kind delete cluster` delete the cluster named `kind`.

The tests are run on the Kubernetes versions of contrib's e2e matrix:
`kindest/node:v1.34.0` and `kindest/node:v1.35.0`. Run them once per version,
with one cluster at a time.

With Podman, every `kind` command needs `KIND_EXPERIMENTAL_PROVIDER=podman` in
front of it. The commands below have it. With Docker, leave it out.

### 2. Create the cluster

Run this from the directory of this file,
`extension/k8sauthextension/testdata/e2e`, because of the path to the
configuration file.

```
KIND_EXPERIMENTAL_PROVIDER=podman kind create cluster \
  --name "${CLUSTER:?}" \
  --image "${NODE_IMAGE:?}" \
  --config kind-config.yaml \
  --kubeconfig "${KUBECONFIG_FILE:?}"
```

`kind-config.yaml` next to this file is contrib's e2e configuration. Creating
the cluster takes well under a minute when the node image is already on the
machine, and longer when it has to be pulled first.

### 3. Approve the kubelet's serving certificate

The configuration makes the kubelet ask for a serving certificate. Nothing
signs that request on its own, so approve it:

```
kubectl --kubeconfig "${KUBECONFIG_FILE:?}" get csr \
  -o=jsonpath='{range.items[?(@.spec.signerName=="kubernetes.io/kubelet-serving")]}{.metadata.name}{" "}{end}' \
  | xargs kubectl --kubeconfig "${KUBECONFIG_FILE:?}" certificate approve
```

Check that it worked:

```
kubectl --kubeconfig "${KUBECONFIG_FILE:?}" get csr
```

There must be at least one request of the signer
`kubernetes.io/kubelet-serving`, and every request of that signer must end up as
`Approved,Issued`. An empty list is not a pass: there is nothing to approve yet,
so run the approve command above again once the request is there. Right after an
approval a request can read `Approved` alone for a few seconds, until the
certificate is signed; ask again then.

Without this step the API server cannot reach the kubelet, so no pod log can be
read, and the tests read the log of every sender. See "When the approval was
forgotten" below for what such a run looks like.

### 4. Load the collector image into the cluster

With Docker:

```
kind load docker-image "${IMAGE:?}" --name "${CLUSTER:?}"
```

With Podman, `kind load docker-image` does not work. Save the image to a file
and load the file:

```
podman save -o "${IMAGE_ARCHIVE:?}" "${IMAGE:?}"
KIND_EXPERIMENTAL_PROVIDER=podman kind load image-archive "${IMAGE_ARCHIVE:?}" --name "${CLUSTER:?}"
```

With Podman the image keeps its `localhost/` name inside the cluster, so
`K8SAUTH_E2E_IMAGE` has to carry that name as well.

Check that the node has the image. The node is a container of the runtime, so
ask the runtime that holds it:

```
podman exec "${CLUSTER:?}-control-plane" crictl images
```

With Docker the same check is `docker exec "${CLUSTER:?}-control-plane" crictl
images`.

### 5. Run the tests

From the directory of the extension, `extension/k8sauthextension`, two
directories above this file:

```
K8SAUTH_E2E_KUBECONFIG="${KUBECONFIG_FILE:?}" \
K8SAUTH_E2E_IMAGE="${IMAGE:?}" \
go test -tags e2e -run 'TestE2E' -count=1 -v -timeout 20m .
```

Both tests together take a little over a minute on a one-node kind cluster,
most of it the wait for the pods. A single test is run with
`-run TestE2EAuthentication` or `-run TestE2EAuthorization`.

A failing run is slower than a passing one, but it is bounded. Every exporter
of a sender sends from the moment that sender starts, so the cases of a phase
wait side by side: a phase in which every case fails costs its two minutes
once, not two minutes per case. A run in which nothing works at all therefore
takes a few minutes per test, not more. The timeout of 20 minutes is contrib's;
keep it.

A test removes everything it created when its process ends by itself, whether
it passed or failed. A run that is stopped from outside, with Ctrl-C, or cut
off by the `-timeout` of `go test`, does not get that far and leaves its
objects behind; "When a run leaves objects behind" below has the command that
removes them. After a run that ended by itself, nothing with the label of the
tests should be left:

```
kubectl --kubeconfig "${KUBECONFIG_FILE:?}" get ns,clusterrole,clusterrolebinding \
  -l app.kubernetes.io/part-of=k8sauth-e2e
```

This must print `No resources found`.

### 6. Delete the cluster

```
KIND_EXPERIMENTAL_PROVIDER=podman kind delete cluster \
  --name "${CLUSTER:?}" --kubeconfig "${KUBECONFIG_FILE:?}"
```

The image archive of step 4 is a copy of the whole image. Remove it when it is
no longer needed:

```
rm -f "${IMAGE_ARCHIVE:?}"
```

## Three things to know about the results

- **Over HTTP every rejection is 401 today.** The collector's HTTP server
  answers 401 for every error an authenticator returns, so a request the access
  check denied gets 401 and not 403. The tests expect 401 for both. When the
  fix in the collector core reaches the product, only the denied HTTP cases of
  `TestE2EAuthorization` become 403: a token the gateway did not accept stays
  401.
- **The deleted pod case is not immediate.** After the holder pod is deleted,
  its token keeps being accepted for up to about 15 seconds: the API server
  keeps an accepted token for 10 seconds, and the gateway's own cache keeps it
  for 5 more. The test waits for the rejection and prints how long it took.
- **A broken connection does not look like a rejection.** A rejected case is
  only accepted as rejected when the sender's error holds the expected code and
  the extension's own text. A TLS fault or a wrong name between a sender and
  the gateway therefore does not show up as a wrong error text. It shows up as
  a phase that waits for its two minutes and then fails with
  `the log of sender <sender> holds no "Exporting failed. Dropping data." line
  of exporter <name>`.

## When a run leaves objects behind

A run whose process did not end by itself does not get to remove its objects:
one that was stopped with Ctrl-C or killed, and one that `go test` cut off at
its `-timeout`, which ends the run with a `test timed out` panic and runs no
cleanup. The next run still works: the gateway of a run stamps the test ID of
that run on everything it forwards, and a check at the sink only looks at the
data of its own run.

Remove the leftovers all the same. Their collectors keep running, so they keep
sending to port 4317 of this machine, and their objects hold cluster-wide RBAC,
a binding of their gateway to `system:auth-delegator`. Every object the tests
create carries the label `app.kubernetes.io/part-of=k8sauth-e2e`:

```
kubectl --kubeconfig "${KUBECONFIG_FILE:?}" delete ns,clusterrole,clusterrolebinding \
  -l app.kubernetes.io/part-of=k8sauth-e2e
```

## When a run does not get going

- **The pods do not start.** The test fails after three minutes with
  `collector pods were not ready` / `timed out after 3m0s`, and prints the
  events of every pod that is not ready. A wrong value in `K8SAUTH_E2E_IMAGE`
  is the usual reason: the name must be the name the node has for the image,
  including `localhost/` when the image came in through Podman. The collectors
  are started with the pull policy `Never`, so the node never goes looking for
  the image, and the events say:

  ```
  Warning  ErrImageNeverPull  kubelet  Container image "localhost/does-not-exist:latest" is not present with pull policy of Never
  Warning  Failed  kubelet  Error: ErrImageNeverPull
  ```

  Load the image into the cluster again, with the name you pass in
  `K8SAUTH_E2E_IMAGE`, and look at `crictl images` on the node.
- **Port 4317 is taken.** The test fails right at the start with `the port of
  the sink is taken`. Find what holds the port, for example with
  `lsof -nP -iTCP:4317`, and stop it.
- **The data of the accepted cases never arrives.** The senders send and the
  gateway accepts, but nothing reaches the test: the gateway cannot reach the
  machine that runs the test. Set `K8SAUTH_E2E_HOST` to an address at which a
  pod reaches that machine.

## When the approval was forgotten

Without step 3 the pods still start, and the cases the test reads from its own
receiver still arrive. Only reading a pod log fails, because the API server
does not trust the kubelet's serving certificate. Every phase that reads a log
then fails: the rejected phase waits for its two minutes and fails like this,
the steps after it fail at once with the same error.

```
    Error:      	Received unexpected error:
    	            	failed to read the log of k8sauth-authn-<id>/sender-<id>: Get
    	            	"https://<node-ip>:10250/containerLogs/k8sauth-authn-<id>/sender-<id>/opentelemetry-collector":
    	            	remote error: tls: internal error
    Error:      	Condition never satisfied
    Messages:   	the gateway did not reject the data of otlp/no-token
```

The same `remote error: tls: internal error` comes back from `kubectl logs`.
The cases of a phase share one deadline, so such a run fails after a few
minutes rather than running out of its 20 minute timeout. Approve the request
and run again.

Nothing has to be cleaned up in between: this run ended by itself, so it
removed its objects. Only a run whose process did not end by itself leaves them
behind, which is the section above.

## The log of a collector in the cluster

While a test runs, its namespaces exist. The gateway's log says why it rejected
a request:

```
kubectl --kubeconfig "${KUBECONFIG_FILE:?}" -n <namespace> logs deploy/gateway \
  -c opentelemetry-collector
```

The sender pods have two containers, so a log is always asked for by container
name:

```
kubectl --kubeconfig "${KUBECONFIG_FILE:?}" -n <namespace> logs deploy/sender \
  -c opentelemetry-collector
```

`deploy/sender` is the sender of `TestE2EAuthentication`. The authorization test
has two senders, `deploy/sender-allowed` and `deploy/sender-denied`.
