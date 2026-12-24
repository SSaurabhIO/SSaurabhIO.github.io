# Kubernetes ServiceAccount Authentication: End-to-End Internals & Cryptographic Deep Dive

**Doc ID:** `K8S-004` | **Topic:** Kubernetes & Cloud | **Updated:** Dec 2026

---

## Abstract & Architectural Overview

In Kubernetes, workloads running inside Pods do not authenticate using human X.509 client certificates or external Identity Providers (IdPs). Instead, Kubernetes provides a native, workload-centric identity primitive: the **ServiceAccount (`v1/ServiceAccount`)**.

Modern Kubernetes authentication relies on **Bound Service Account Tokens**—cryptographically signed JSON Web Tokens (JWTs, RFC 7519) dynamically issued via the `TokenRequest` subresource (`authentication.k8s.io/v1`), projected into Pod filesystems as `tmpfs` memory-backed volumes by the `kubelet`, rotated automatically before expiration, and verified statelessly by `kube-apiserver` alongside live object-existence checks against `etcd`.

---

## 1. Evolution: Legacy Static Secrets vs. Bound Projected Tokens

Prior to Kubernetes v1.24 (`LegacyServiceAccountTokenNoAutoGeneration`), creating a `ServiceAccount` automatically triggered a background controller (`tokens-controller`) to generate a permanent `kubernetes.io/service-account-token` Secret containing a non-expiring JWT.

| Security Dimension | Legacy Secret-Based Tokens (Pre-v1.24) | Bound Projected Tokens (v1.22+ Default) |
| :--- | :--- | :--- |
| **Lifespan & Expiration** | Non-expiring (`exp` claim omitted); valid until the Secret is manually deleted. | Time-bound (`expirationSeconds`, default `3600s` / 1 hour); auto-rotated by `kubelet`. |
| **Audience Scoping** | Unscoped; any service accepting cluster JWTs could be replayed against (`confused deputy`). | Audience-bound (`aud` claim); `kube-apiserver` rejects tokens minted for external audiences (e.g., `vault`, `sts.amazonaws.com`). |
| **Object Binding** | Bound only to the `ServiceAccount` object. | Cryptographically bound to specific **Pod UID**, **Node UID**, and **ServiceAccount UID**; deleted Pods immediately invalidate their tokens. |
| **Storage & Exposure** | Persisted at rest in `etcd` as a readable `Secret` object; exposed to any user with `get secrets` RBAC. | Never stored in `etcd`; minted in memory via `TokenRequest` API and mounted into Pod `tmpfs` RAM. |
| **Revocation** | Requires deleting the Secret and restarting all Pods referencing it. | Automatic upon Pod termination, Node deletion, or TTL expiry. |

---

## 2. Pod Admission & Kubelet Projected Volume Lifecycle

When a Pod is submitted to `kube-apiserver`, an internal admission plugin and the node's `kubelet` coordinate token provisioning without storing credentials in `etcd`.

### Step 1: ServiceAccount Admission Controller Injection
1. **Default Assignment:** If `spec.serviceAccountName` is omitted on a Pod manifest, the `ServiceAccount` admission controller assigns `default`.
2. **Projected Volume Injection:** Unless `automountServiceAccountToken: false` is set on the Pod or ServiceAccount, the admission controller mutates the Pod spec to append a `projected` volume named `kube-api-access-<random-suffix>` and mounts it into every container at `/var/run/secrets/kubernetes.io/serviceaccount`.
3. **Three Projected Sources:**
   * `token` (`serviceAccountToken` source): Requests a short-lived JWT with `expirationSeconds: 3607` (1 hour + 7 seconds) for the cluster's default API audience.
   * `ca.crt` (`configMap` source): Projects the cluster root CA bundle from `kube-root-ca.crt` so in-cluster clients verify `kube-apiserver` TLS.
   * `namespace` (`downwardAPI` source): Projects `metadata.namespace` as a plain-text file so workloads know their own namespace.

```yaml
# Conceptual representation of the projected volume injected by ServiceAccount Admission
volumes:
  - name: kube-api-access-x9k2p
    projected:
      defaultMode: 420
      sources:
        - serviceAccountToken:
            expirationSeconds: 3607
            path: token
        - configMap:
            name: kube-root-ca.crt
            items:
              - key: ca.crt
                path: ca.crt
        - downwardAPI:
            items:
              - path: namespace
                fieldRef:
                  apiVersion: v1
                  fieldPath: metadata.namespace
```

### Step 2: Kubelet `TokenRequest` & Proactive Rotation
1. **Token Minting:** When scheduling the Pod onto a worker node, the `kubelet` calls the `ServiceAccount` `TokenRequest` subresource (`POST /api/v1/namespaces/<ns>/serviceaccounts/<sa>/token`) on behalf of the Pod, passing the Pod's `name` and `uid` in `boundObjectRef`.
2. **In-Memory Mount:** `kube-apiserver` signs the JWT using `--service-account-signing-key-file` and returns it over TLS. The `kubelet` writes the token directly into the Pod's `tmpfs` memory mount (`0644` or `0600` depending on `fsGroup`).
3. **80% TTL Rotation Threshold:** The `kubelet` tracks token expiration locally and proactively requests a fresh token when **80% of the token's TTL has elapsed** (or every **24 hours** for long-lived custom projections), atomically swapping the symlink inside `/var/run/secrets/kubernetes.io/serviceaccount/token`.
4. **Client SDK Reloading:** Official Kubernetes client libraries (`client-go`, Python `kubernetes`, Java fabric8) periodically re-read `/var/run/secrets/kubernetes.io/serviceaccount/token` from disk (typically every 60 seconds) to pick up rotated tokens seamlessly.

---

## 3. Cryptographic Anatomy of a Bound ServiceAccount JWT

A projected ServiceAccount token is a standard 3-part Base64URL-encoded JWT (`<header>.<payload>.<signature>`).

### JOSE Header
```json
{
  "alg": "RS256",
  "kid": "9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e"
}
```
* **`alg`:** Asymmetric signature algorithm—typically `RS256` (RSA PKCS#1 v1.5 with SHA-256) or `ES256` (ECDSA P-256).
* **`kid` (Key ID):** SHA-256 thumbprint of the public signing key, enabling zero-downtime signing key rotation by allowing `kube-apiserver` to verify tokens signed by both old and new keys concurrently.

### JWT Claims Payload
```json
{
  "aud": [
    "https://kubernetes.default.svc.cluster.local"
  ],
  "exp": 1782345607,
  "iat": 1782342000,
  "iss": "https://kubernetes.default.svc.cluster.local",
  "jti": "c4b1e8a2-7f93-4d21-b8e6-1a9d0c5f3e2b",
  "kubernetes.io": {
    "namespace": "payments",
    "node": {
      "name": "ip-10-24-18-92.ap-south-1.compute.internal",
      "uid": "71f92a10-4b3c-4e89-9a12-8c7d6e5f4a3b"
    },
    "pod": {
      "name": "ledger-worker-6d8f9b7c4-k2p9x",
      "uid": "e9a8b7c6-d5e4-4f3a-2b1c-0d9e8f7a6b5c"
    },
    "serviceaccount": {
      "name": "ledger-sa",
      "uid": "a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d"
    },
    "warnafter": 1782344886
  },
  "nbf": 1782342000,
  "sub": "system:serviceaccount:payments:ledger-sa"
}
```

### Claim-by-Claim Breakdown
* **`iss` (Issuer):** Matches `--service-account-issuer` configured on `kube-apiserver` (in EKS, this is the cluster's public OIDC endpoint URL).
* **`sub` (Subject):** Canonical Kubernetes RBAC username formatted strictly as `system:serviceaccount:<namespace>:<serviceaccount-name>`.
* **`aud` (Audience):** Array of intended recipients. For in-cluster API calls, it matches `--api-audiences`. For external federation (e.g., AWS STS or HashiCorp Vault), custom projected volumes override this to `sts.amazonaws.com` or `vault`.
* **`exp` / `nbf` / `iat`:** Unix epoch timestamps enforcing strict validity windows (`NotBefore`, `IssuedAt`, and `Expiration`).
* **`jti` (JWT ID):** Unique UUID per minted token for audit correlation in `kube-apiserver` audit logs (`authentication.k8s.io/v1` annotations).
* **`kubernetes.io` (Private Claim Namespace):**
  * `serviceaccount.uid`: Prevents an attacker from deleting a `ServiceAccount` and recreating one with the same name to inherit old tokens.
  * `pod.uid` & `node.uid`: Binds the token to the live Pod and Node lifecycle.
  * `warnafter`: Timestamp (at ~80% of TTL) after which `kube-apiserver` logs an audit warning if a client still uses an unrotated token.

---

## 4. `kube-apiserver` Verification Pipeline

When a Pod sends an HTTPS request with `Authorization: Bearer <JWT>`, `kube-apiserver` executes its authenticator chain before RBAC authorization or admission control:

```text
Pod HTTPS Request (Authorization: Bearer <JWT>)
   │
   ▼
[1. Bearer Token Extractor] ──► Strips "Bearer " prefix from Authorization header
   │
   ▼
[2. JWT Header & Key Lookup] ──► Matches "kid" against --service-account-key-file public keys
   │
   ▼
[3. Cryptographic Signature] ──► Verifies RS256/ES256 signature & checks exp / nbf timestamps
   │
   ▼
[4. Audience Validation] ────► Confirms token "aud" intersects with --api-audiences
   │
   ▼
[5. Live Object Validation] ──► Checks informer cache: SA UID, Pod UID, and Node UID still exist
   │
   ▼
[6. UserInfo Construction] ───► Maps identity to User: system:serviceaccount:<ns>:<sa>
                                 Groups: ["system:serviceaccounts", "system:serviceaccounts:<ns>", "system:authenticated"]
```

### Why Step 5 (Live Object Validation) Is Critical
Although JWT signature verification is stateless, `kube-apiserver` maintains an in-memory informer watch on `ServiceAccounts`, `Pods`, and `Nodes`. During Step 5:
1. It verifies that `ServiceAccount` `<sa>` in `<ns>` exists and its `metadata.uid` matches `kubernetes.io.serviceaccount.uid`.
2. If `kubernetes.io.pod` is present in the token, it verifies that the Pod still exists and its `metadata.uid` matches `kubernetes.io.pod.uid`.
3. If the Pod is deleted or evicted, **the token is immediately rejected with HTTP `401 Unauthorized`**, even if `exp` is still 45 minutes in the future.

---

## 5. External Verification Models: `TokenReview` vs. OIDC Discovery

External systems (such as HashiCorp Vault, AWS STS, SPIRE, or custom microservices) can validate Kubernetes ServiceAccount tokens using two distinct architectural patterns:

### Model A: Online Stateful Validation (`TokenReview` API)
Used by systems with network access to `kube-apiserver` (e.g., HashiCorp Vault Kubernetes Auth Method):
1. The workload sends its projected JWT to the external service.
2. The external service calls `POST /apis/authentication.k8s.io/v1/tokenreviews` on `kube-apiserver`, passing the JWT and its expected `audiences`.
3. `kube-apiserver` runs its full 6-step pipeline (including live Pod/SA UID checks) and returns `status.authenticated: true` along with `user.username`, `user.uid`, and `user.groups`.

### Model B: Offline Stateless Federation (OIDC Discovery & JWKS)
Used by cloud providers and external SaaS platforms (e.g., AWS EKS IRSA, GCP Workload Identity) that cannot reach a private `kube-apiserver`:
1. The external IdP fetches `/.well-known/openid-configuration` from `--service-account-issuer` to locate `jwks_uri` (`/openid/v1/jwks`).
2. It caches the cluster's public RSA/ECDSA keys locally.
3. When a workload presents a custom audience-bound JWT (e.g., `aud: sts.amazonaws.com`), the external service verifies the signature, `iss`, `aud`, `sub`, and `exp` locally using the cached JWKS keys without making a callback to `kube-apiserver`.

> **Key Trade-Off:** OIDC Discovery validation does not call `kube-apiserver` at verification time, meaning it cannot detect premature Pod deletion before `exp`. Always keep external federated token TTLs short (e.g., `3600s`).

---

## 6. Inspection, Debugging & Hardening Best Practices

### Inspecting a Live Projected Token Inside a Pod
```bash
# Decode the JWT header and payload inside a running container
TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token)
echo "$TOKEN" | cut -d'.' -f1 | base64 -d 2>/dev/null | jq .
echo "$TOKEN" | cut -d'.' -f2 | base64 -d 2>/dev/null | jq .
```

### Minting a Short-Lived Scoped Token for Testing (`kubectl create token`)
```bash
# Request a 10-minute token bound to a specific Pod and custom audience
kubectl create token ledger-sa   --namespace=payments   --audience="https://vault.internal"   --bound-object-kind=Pod   --bound-object-name=ledger-worker-6d8f9b7c4-k2p9x   --duration=10m
```

### Production Hardening Checklist
1. **Disable Default Automounting:** Set `automountServiceAccountToken: false` on the `default` ServiceAccount in every namespace and on Pods that do not call the Kubernetes API.
2. **Never Mint Tokens for `kube-apiserver` Audience for External Services:** When integrating with Vault, AWS, or third-party APIs, always define a dedicated `projected` volume with a distinct `audience` string so a compromised external service cannot replay that JWT against `kube-apiserver`.
3. **Restrict Node Token Requests (`ServiceAccountNodeAudienceRestriction`):** Enable node audience restrictions so a compromised worker node's `kubelet` can only request tokens for Pods actively scheduled onto that specific node.
4. **Rotate Signing Keys Periodically:** Rotate `--service-account-signing-key-file` while keeping the previous public key in `--service-account-key-file` until all active projected tokens expire.
