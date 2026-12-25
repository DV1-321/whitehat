# Reading a Kubernetes cluster

whitehat can read a cluster and say which ways lead from it into the machine it
runs on, and from outside into it. A pod inside the cluster does the reading,
with a service account that may only look.

## What it checks

| Check | Why it matters |
|---|---|
| Pods that are privileged, share the node's processes or network, or mount folders of the node | Such a pod is not shut in. Whoever takes over the program in it is on the machine. |
| Services of type NodePort or LoadBalancer, or with outside addresses | The cluster opens these on the machine. |
| Volumes that are a drive or a system folder of the machine | A pod that mounts one can read or change the machine. |
| Who holds the role cluster-admin | That holder owns the cluster, and through a privileged pod, the machine. |
| A new pod with such reach in the cluster's own namespaces | One more among the cluster's own parts is easy to overlook. |

Not checked: what the programs in the pods do, known weaknesses of images and
of Kubernetes itself, rights given inside single namespaces, network policies.
The report says so each time.

## Does this protect the whole machine?

No. A pod sees the cluster, not the computer. On Docker Desktop the cluster
runs in a small Linux machine inside Windows; a pod there cannot see Windows'
services, accounts, firewall or event log. To see the whole of a node, a pod
would have to be privileged and mount the node's disk, which is the very thing
this check reports as a risk.

The computer is covered by whitehat's own install on it: the daily inventory,
the hourly round and the live watch. The cluster is one more host beside it.
Together they cover the machine while it is on.

## What the pod may do

- It makes GET requests to the cluster's own API: the version, and six lists
  (nodes, namespaces, pods, services, volumes, cluster-wide role bindings).
  `whitehat collect-k8s -list` prints them. Nothing else can be asked.
- Its role allows get and list on those kinds, and nothing more. No secrets,
  no ConfigMaps, no logs, no exec, no change of any kind.
- A pod's definition can hold passwords (the values of its environment
  variables). whitehat never reads those fields, so they cannot reach the file.
  A role that may list pods could read them, though. That is the one thing this
  credential can see that you may not want seen; the token never leaves the pod.
- It may write into one folder: `k8s-inbox` in your environment folder. It
  cannot write into `inventory`. whitehat, outside the cluster, takes a file
  from the inbox only when it is a cluster's snapshot of a cluster your charter
  names. Anything else is renamed to `.refused` and reported.
- It runs as an ordinary user with a read-only file system, in a namespace
  that enforces the "restricted" pod security level.

The token is a credential. The cluster issues it, keeps it and can take it
back (`kubectl delete -k deploy/k8s-collector`). whitehat on your computer
never holds it.

## Setting it up

You run these; whitehat does not. Replace `cluster1`, the folder and the
version with your own.

1. In CHARTER.md, add the cluster to the Hosts table and check the file:

   ```
   | cluster1 | my cluster | kubernetes | high | k8s | |
   ```

   ```
   whitehat charter -env C:\envs\home
   whitehat charter -env C:\envs\home -accept
   ```

2. Create the inbox folder:

   ```
   mkdir C:\envs\home\k8s-inbox
   ```

3. The image. Each release publishes one for amd64 and arm64, and
   `cronjob.yaml` already names it, so the cluster pulls it by itself:

   ```
   ghcr.io/dv1-321/whitehat:0.3.79
   ```

   To pin exactly what runs, replace the version with the digest that
   `docker buildx imagetools inspect ghcr.io/dv1-321/whitehat:0.3.79` prints
   (`ghcr.io/dv1-321/whitehat@sha256:...`).

   To build it yourself instead, from a release: copy the file `whitehat` out
   of `whitehat-0.3.79-linux-amd64.zip` (check the zip against SHA256SUMS.txt)
   into `deploy/k8s-collector`, then:

   ```
   docker build -t whitehat:0.3.79 deploy/k8s-collector
   ```

   Or from the source, with the tests run inside the build:

   ```
   docker build -f deploy/docker/Dockerfile -t whitehat:0.3.79 --build-arg VERSION=0.3.79 .
   ```

   Then set `image: whitehat:0.3.79` and `imagePullPolicy: Never` in
   `cronjob.yaml`. On Docker Desktop the cluster uses the images Docker has,
   so nothing is pushed anywhere. On another cluster, load the image onto its
   nodes.

4. Set three values in `deploy/k8s-collector`:
   - `cronjob.yaml`: the cluster's name after `-host`.
   - `inbox.yaml`: the path of the inbox folder as the cluster sees it.
     On Docker Desktop this path exists only in a cluster of the type
     "kubeadm". A cluster of the type "kind" sees no folder of the computer:
     the pod stays in `ContainerCreating` and its events say "hostPath type
     check failed". Choose kubeadm under Settings, Kubernetes (changing the
     type resets the cluster).
   - `networkpolicy.yaml`: the API's address, if your cluster enforces policies.

5. Apply it, and check what the reader may do:

   ```
   kubectl apply -k deploy/k8s-collector
   kubectl auth can-i --list --as=system:serviceaccount:whitehat-collector:whitehat-reader
   kubectl auth can-i get secrets -A --as=system:serviceaccount:whitehat-collector:whitehat-reader
   ```

   The last line must answer `no`.

6. Run it once instead of waiting for the hour, and read its log:

   ```
   kubectl -n whitehat-collector create job first --from=cronjob/whitehat-collect
   kubectl -n whitehat-collector logs job/first
   ```

7. Assess. The file is taken from the inbox first.

   ```
   whitehat assess -env C:\envs\home
   ```

After that the pod writes once an hour, and the agent's round and the page
take the file in by themselves.

## When something is expected

- A service you mean to be open: add its port to Expected listeners in the
  charter, with the cluster as host.
- A pod that needs its reach, or an account of yours with cluster-admin:
  answer "I expect this" on the finding.

## Taking it away

```
kubectl delete -k deploy/k8s-collector
```

Then remove the cluster's row from the charter.

## Running the daily jobs in a cluster

This is a separate thing from the reading above, and you do not need it for
it: `deploy/k8s` runs whitehat's two daily steps as CronJobs, the download of
the public threat data (`whitehat-feeds`) and the assessment
(`whitehat-assess`). Collection stays on the computers.

```
kubectl apply -k deploy/k8s
```

Before you apply it, look at three things. As the files are written:

- **The folder.** `pv-env.yaml` names your environment folder as the cluster
  sees it. The path in it is `C:\envs\home` on Docker Desktop for Windows;
  change it for another folder or cluster.

- **The times are UTC.** The feeds job starts at 04:17 UTC and the assessment
  at 04:47 UTC every day, which may be the middle of your day. Both files
  carry the line `timeZone: "Etc/UTC"`. For a run in your night, put your own
  zone there, in both files, as an IANA name:

  ```
  timeZone: "Europe/Berlin"
  ```

  The hours and minutes of `schedule` are then read in that zone, with its
  summer time. The field needs Kubernetes 1.27 or newer (`kubectl version`
  shows the server's). On an older cluster, delete the line: the times are
  then those of the cluster's control plane, which is UTC on most clusters.
  The collector's job (`deploy/k8s-collector/cronjob.yaml`) carries the same
  line; it runs every hour, so the zone changes nothing there.

- **No model is asked.** In `cronjob-assess.yaml` the argument after `-model`
  is empty, so the report gets the summary whitehat computes by itself, and
  Ollama is never contacted. For a model's paragraph under that summary, put
  the name of a model your Ollama has between the quotes (`ollama list` shows
  the names):

  ```
  args: ["assess", "-env", "/env", "-data", "/data", "-skills", "/skills",
         "-model", "mistral", "-ollama", "http://host.docker.internal:11434"]
  ```

  The model must answer at the address after `-ollama` as a pod sees it. On
  Docker Desktop, `host.docker.internal` is your computer, so the Ollama that
  runs there is reached. On another cluster, put the address of the machine
  that runs Ollama there, let Ollama listen on that address, and put the same
  address into the rule `assess-ollama-only` in `networkpolicy.yaml`; that
  rule lets the assessment's pod reach port 11434 of one address and nothing
  else. If the model cannot be reached or its paragraph does not pass
  whitehat's check, the report is written all the same, without it.

To run a job once instead of waiting for its time:

```
kubectl -n whitehat create job first --from=cronjob/whitehat-feeds
kubectl -n whitehat logs job/first
```

If you applied `deploy/k8s` from release 0.3.79 or earlier, the volume had
another name, and Kubernetes does not let a claim change its volume. Remove
the old pair once, then apply again; the folder and what is in it stay:

```
kubectl -n whitehat delete pvc whitehat-env
kubectl delete pv <the old volume name, as kubectl get pv shows it>
kubectl apply -k deploy/k8s
```