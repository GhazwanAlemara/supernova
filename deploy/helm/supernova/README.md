# Supernova Helm starter chart

Requires Helm 3, a Kubernetes cluster with a provisioner for a ReadWriteOnce
PersistentVolumeClaim (or a matching pre-provisioned volume), and a Supernova
image available to the cluster. This chart does not assume a public registry
image exists.

For a local kind cluster, build from the repository root and load the image:

```sh
docker build -t supernova-gateway:1.0.0 .
kind load docker-image supernova-gateway:1.0.0
```

For other clusters, push the equivalent image to your registry, then set
`image.repository` and `image.tag` when installing. Configure registry
credentials on the cluster if needed.

Create a namespace and a Secret with a randomly generated admin token. The
file is removed after creation; keep the token in a secure password manager if
you need to use the management API.

```sh
kubectl create namespace supernova
umask 077
token_file=$(mktemp)
openssl rand -hex 32 | tr -d '\n' > "$token_file"
kubectl -n supernova create secret generic supernova-admin \
  --from-file=SUPERNOVA_ADMIN_TOKEN="$token_file"
rm -f "$token_file"

helm upgrade --install gateway ./deploy/helm/supernova -n supernova
kubectl -n supernova rollout status deployment/gateway-supernova
kubectl -n supernova port-forward service/gateway-supernova 8787:8787
```

In another terminal, `curl --fail http://localhost:8787/health` checks the
HTTP health endpoint. The management API requires the bearer token. Do not
expose the service to the public internet without appropriate TLS and access
controls. The chart intentionally uses a ClusterIP Service.

SQLite is stored in `/app/data/supernova.db` on a PVC. The Deployment runs as
UID/GID 1000 (the Dockerfile's node user), with a filesystem group of 1000 to
permit writes on supporting storage drivers. Use a single replica and Recreate
rollouts to avoid concurrent writers; upgrades can briefly interrupt service.
Back up the database before upgrades or uninstalling: uninstalling the release
deletes its PVC, and the storage provider's reclaim policy determines whether
the underlying data survives.

Useful overrides:

| Value | Meaning |
| --- | --- |
| `adminSecret.name`, `adminSecret.key` | Existing Secret and key (same namespace) |
| `persistence.size` | Requested size (default 1Gi) |
| `persistence.storageClassName` | Storage class; null uses cluster default |
| `resources` | Container requests and limits |

Validate locally:

```sh
helm lint ./deploy/helm/supernova
helm template gateway ./deploy/helm/supernova -n supernova
```
