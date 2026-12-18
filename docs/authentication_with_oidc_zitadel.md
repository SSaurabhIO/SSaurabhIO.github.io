## Kubernetes OIDC Authentication & Group RBAC Setup Guide

This guide provides the complete end-to-end steps to configure OpenID Connect (OIDC) authentication for a Kubernetes cluster (Docker Desktop) using **Zitadel** as the Identity Provider, `kubelogin` for CLI browser authentication, and Kubernetes Role-Based Access Control (RBAC) for group-level authorization.

### Phase 1: Configure Zitadel (OIDC Identity Provider)

1. **Create a Zitadel Instance:** Sign into the Zitadel Cloud Portal and create a Free instance (Provide name like `K8S` and region). Open your instance URL (`https://<your-instance>.zitadel.cloud`) and sign in as the instance administrator.
2. **Create a Project:** Navigate to **Projects -> click New** -> name it like `Kubernetes`. Open the project's General settings, enable **"Return user roles during authentication"**, and click **Save**.
3. **Create a Role (with Group):** Go to the **Roles** tab inside your project and click **New**. Enter the Key (e.g., `developers`), Display Name (`developers`), and Group name (`developers`), then click **Save**.
4. **Create a Native OIDC Application:** Go to **Applications** inside your project -> click **New**. Select Name: `Kube`, Type: `Native`, and Authentication Method: `PKCE`. Under Redirect Settings, add `http://localhost:8000` and `http://localhost:18000` (enable **Development Mode**). Click on **create** to create the application.
5. **Application Configuration and Settings:** Select the application and under Token Settings, enable **"User roles inside ID Token"** and **"Include user's profile info in the ID Token"**, then click **Save**. Copy your **Client ID** and **Issuer URL** (`https://<your-instance>.zitadel.cloud`).
6. **Create a User & Assign the Role:** Navigate to **Users** -> create a user (e.g., `abc`) with a password and verified email. Return to your project's **Role Assignments** tab, click **New**, select user `abc`, check `developers`, and click **Save**.
7. **Create action (for Group authentication in Kubernetes):** Navigate to **Actions**. Click on **New**. Provide a name for Action like `groupsClaim` and below JavaScript function to publish group details in token:

```javascript
function groupsClaim(ctx, api) {
  if (ctx.v1.user.grants === undefined || ctx.v1.user.grants.count == 0) {
    return;
  }
  let groups = [];
  ctx.v1.user.grants.grants.forEach((claim) => {
    claim.roles.forEach((role) => {
      if (groups.indexOf(role) === -1) {
        groups.push(role);
      }
    });
  });
  api.v1.claims.setClaim('groups', groups);
}
```

Then scroll down to **Flows**. Select **"Complement Token"** from drop down. Add both triggers **"Pre access token creation"** and **"Pre Userinfo creation"** for Actions created (`groupsClaim`) above.

### Phase 2: Configure Kubernetes (`kube-apiserver`)

Configure `kube-apiserver` inside Docker Desktop's control plane container to validate JWTs issued by Zitadel and map username and group claims.

#### 1. Enter the Control Plane Container & Back Up the Manifest

```shell
docker exec -it desktop-control-plane bash
cp /etc/kubernetes/manifests/kube-apiserver.yaml /tmp/kube-apiserver.yaml.bak
```

#### 2. Add OIDC Flags to `/etc/kubernetes/manifests/kube-apiserver.yaml`

Open the file with `vi` and add these double-quoted flags under `spec.containers.command` (matching the existing 4-space indentation):

```yaml
    - "--oidc-issuer-url=https://<your-instance>.zitadel.cloud"
    - "--oidc-client-id=<YOUR_ZITADEL_CLIENT_ID>"
    - "--oidc-username-claim=preferred_username"
    - "--oidc-username-prefix=-"
    - "--oidc-groups-claim=groups"
    - "--oidc-groups-prefix=oidc:" # in case you want to prefix group with oidc
```

#### 3. Exit & Verify Restart

Save and exit `vi` (`:wq`), type `exit`, and wait ~20 seconds for the static pod to restart:

```shell
kubectl get pods -n kube-system
```

### Phase 3: Create RBAC Permissions for the Group

Bind your Zitadel role (`oidc:dev-team` or `oidc:developers` matching your Role Key) to a namespace-scoped `Role` inside the `dev` namespace so any developer assigned to the group in Zitadel inherits access automatically:

```shell
# 1. Create the 'dev' namespace
kubectl create namespace dev --dry-run=client -o yaml | kubectl apply -f -

# 2. Create a namespace-scoped Role (or reuse Kubernetes' built-in 'edit' ClusterRole)
cat <<EOF | kubectl apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: dev-namespace-role
  namespace: dev
rules:
- apiGroups: ["", "apps", "batch", "networking.k8s.io"]
  resources: ["pods", "deployments", "services", "configmaps", "secrets", "jobs", "ingresses"]
  verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
EOF

# 3. Bind the Role to the Zitadel group ('oidc:' prefix + role key)
kubectl create rolebinding oidc-dev-team \
  --role=dev-namespace-role \
  --group=oidc:dev-team \
  --namespace=dev
```

### Phase 4: Configure `kubelogin` on the Client Machine

1. **Install kubelogin:** Install via Homebrew on macOS (`brew install int128/kubelogin/kubelogin`) or Winget on Windows (`winget install int128.kubelogin`).
2. **Add OIDC Credentials to Your Local kubeconfig:**

```shell
kubectl config set-credentials abc \
  --exec-api-version=client.authentication.k8s.io/v1beta1 \
  --exec-command=kubectl \
  --exec-arg=oidc-login \
  --exec-arg=get-token \
  --exec-arg=--oidc-issuer-url=https://<your-instance>.zitadel.cloud \
  --exec-arg=--oidc-client-id=<YOUR_ZITADEL_CLIENT_ID> \
  --exec-arg=--oidc-extra-scope=email \
  --exec-arg=--oidc-extra-scope=profile
```

3. **Verify Authentication & Authorization:**

```shell
# Opens browser to log into Zitadel and lists pods in 'dev' (Should succeed)
kubectl get pods -n dev --user=abc

# Verify isolation in restricted namespaces (Should return Forbidden for User "abc")
kubectl get pods -n kube-system --user=abc
```

### Key Troubleshooting Takeaways

- **YAML Quoting:** Always wrap `--oidc-*` flags in double quotes (`"--oidc-..."`) inside `kube-apiserver.yaml` so colons (`:` and `https://`) are parsed as strings rather than YAML key-value objects.
- **Zitadel Role Group Field:** When creating a Role in Zitadel, ensure the **Group** field and **Role Assignments** are properly populated so Zitadel embeds the role claim into the ID token.
- **Token Caching:** Whenever you update user roles or token settings in Zitadel, delete `~/.kube/cache/oidc-login` so `kubelogin` fetches a fresh JWT.
- **JWT Inspection:** Run `kubectl oidc-login get-token ...` and Base64-decode the middle JWT payload segment to inspect exact claims (`preferred_username` and `roles`) when debugging RBAC.
