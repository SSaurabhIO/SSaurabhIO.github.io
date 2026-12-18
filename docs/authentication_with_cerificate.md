## Add New Users & Groups to Kubernetes Cluster

Complete operational guide for onboarding individual users and RBAC groups into a Kubernetes cluster using native X.509 client certificates, Kubernetes `CertificateSigningRequest` (CSR) approval, standalone kubeconfig generation, and automated Bash provisioning.

### Part 1: Add a Single User to a Kubernetes Cluster

#### 1. Generate a Private Key for the User

```shell
openssl genrsa -out dev-user.key 2048
```

#### 2. Create a CSR (Certificate Signing Request)

```shell
openssl req -new -key dev-user.key -out dev-user.csr -subj "/CN=dev-user"
```

#### 3. Base64-Encode the CSR

```shell
cat dev-user.csr | base64 | tr -d "\n"
```

#### 4. Create a Kubernetes CertificateSigningRequest Manifest

Embed the single-line base64-encoded CSR string inside `dev-user-csr.yaml`:

```yaml
cat <<EOF > dev-user-csr.yaml
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: dev-user-csr
spec:
  request: $(cat dev-user.csr | base64 | tr -d "
")
  signerName: kubernetes.io/kube-apiserver-client
  expirationSeconds: 86400  # one day
  usages:
  - digital signature
  - key encipherment
  - client auth
EOF
```

#### 5. Apply, Inspect, and Approve the CSR

```shell
# Submit the CSR to the Kubernetes API server
kubectl apply -f dev-user-csr.yaml

# Verify CSR status
kubectl describe csr dev-user-csr

# Approve the CSR
kubectl certificate approve dev-user-csr
```

#### 6. Extract the Signed Client Certificate

```shell
kubectl get csr dev-user-csr -o jsonpath='{.status.certificate}' | base64 -d > dev-user.crt
```

#### 7. Build a Standalone Kubeconfig File

```shell
# Extract cluster name, API endpoint, and CA certificate from your admin context
CLUSTER_NAME=$(kubectl config view --minify -o jsonpath='{.clusters[0].name}')
SERVER_URL=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > ca.crt

# Add cluster details to new kubeconfig
kubectl config --kubeconfig=dev-user.kubeconfig set-cluster "$CLUSTER_NAME" \
  --server="$SERVER_URL" --certificate-authority=ca.crt --embed-certs=true

# Add user credentials to new kubeconfig
kubectl config --kubeconfig=dev-user.kubeconfig set-credentials dev-user \
  --client-certificate=dev-user.crt --client-key=dev-user.key --embed-certs=true

# Create and activate context defaulting to the 'dev' namespace
kubectl config --kubeconfig=dev-user.kubeconfig set-context dev-context \
  --cluster="$CLUSTER_NAME" --namespace=dev --user=dev-user
kubectl config --kubeconfig=dev-user.kubeconfig use-context dev-context
```

#### 8. Create Role & RoleBinding and Verify Access

```shell
# 1. Create a standard Role inside the 'dev' namespace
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

# 2. Bind dev-user to this specific Role
kubectl create rolebinding dev-user-binding \
  --role=dev-namespace-role --user=dev-user --namespace=dev

# 3. Verify permissions (Should output "yes", then "no")
kubectl --kubeconfig=dev-user.kubeconfig auth can-i create deployments -n dev
kubectl --kubeconfig=dev-user.kubeconfig auth can-i get pods -n kube-system

# 4. Clean up temporary local files (keep dev-user.kubeconfig to share)
rm -f dev-user.key dev-user.csr dev-user.crt ca.crt
```

### Part 2: How X.509 Certificate Authentication Works

1. **Cluster Bootstrapping:** The Cluster Root CA key pair is created during cluster setup. `kube-controller-manager` holds the CA Private Key (to sign requests), and `kube-apiserver` holds the CA Public Certificate (`ca.crt`) to verify incoming client certificates.
2. **User Key & CSR Generation:** The user generates a private key (`dev-user.key`) and a CSR file (`dev-user.csr`).
3. **CSR Submission & Approval:** You submit the CSR with `signerName: kubernetes.io/kube-apiserver-client` and approve it.
4. **Signing:** The `csrsigning` controller inside `kube-controller-manager` signs the CSR using the cluster root CA private key and writes the signed certificate to `.status.certificate`.
5. **Authentication:** When the user runs `kubectl`, `kube-apiserver` verifies the signature against the root CA and extracts the user's `CN` (Common Name) as username and `O` (Organization) fields as Kubernetes Groups.

### Part 3: Scaling Access with Kubernetes Groups

Creating individual `RoleBinding` rules for every developer does not scale. Instead, bind RBAC permissions once to a **Group**, and embed the group name in each user's certificate Organization field (`/O=<group-name>`).

#### 1. Bind Permissions to Groups (One-Time Setup)

```shell
# Namespace-scoped RoleBinding for 'dev-team'
kubectl create rolebinding dev-team-binding \
  --role=dev-namespace-role --group=dev-team --namespace=dev

# Cluster-wide read-only ClusterRoleBinding for 'cluster-viewers'
kubectl create clusterrolebinding cluster-viewers-binding \
  --clusterrole=view --group=cluster-viewers

# Verify group permissions via impersonation before onboarding users
kubectl auth can-i create deployments -n dev --as=test-user --as-group=dev-team
kubectl auth can-i get pods --all-namespaces --as=test-user --as-group=cluster-viewers
kubectl auth can-i delete pods -n dev --as=test-user --as-group=cluster-viewers
```

#### 2. Issue Certificates with Single or Multiple Groups

Repeat the `/O=` attribute in the OpenSSL `-subj` flag to assign a user to multiple groups simultaneously:

```shell
# Single group example (/O=dev-team)
openssl genrsa -out alice.key 2048
openssl req -new -key alice.key -out alice.csr -subj "/CN=alice/O=dev-team"

# Multiple groups example (/O=dev-team/O=cluster-viewers)
openssl genrsa -out bob.key 2048
openssl req -new -key bob.key -out bob.csr -subj "/CN=bob/O=dev-team/O=cluster-viewers"

# Verify embedded groups in the signed certificate
openssl x509 -in bob.crt -noout -subject
# Output: subject=O = dev-team, O = cluster-viewers, CN = bob
```

### Part 4: Production Bash Script (`create-k8s-user.sh`)

Use this self-contained script to generate keys, submit and approve the CSR, embed comma-separated groups, package a standalone kubeconfig, and automatically clean up temporary files:

```bash
#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "Usage: $0 <username> <group1,group2,...> [default-namespace]"
  echo "Example: $0 bob dev-team,cluster-viewers dev"
  exit 1
fi

USERNAME="$1"
GROUPS_CSV="$2"
DEFAULT_NS="${3:-default}"
CSR_NAME="${USERNAME}-csr"
KUBECONFIG_FILE="${USERNAME}.kubeconfig"

# Build the OpenSSL subject string (/CN=user/O=group1/O=group2)
SUBJECT="/CN=${USERNAME}"
IFS=',' read -ra GROUP_ARRAY <<< "$GROUPS_CSV"
for grp in "${GROUP_ARRAY[@]}"; do
  SUBJECT="${SUBJECT}/O=${grp}"
done

# Create a secure temporary directory and clean it up automatically on exit
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

echo "1. Generating private key and CSR for '${USERNAME}' (Groups: ${GROUPS_CSV})..."
openssl genrsa -out "${TMP_DIR}/${USERNAME}.key" 2048 2>/dev/null
openssl req -new -key "${TMP_DIR}/${USERNAME}.key" \
  -out "${TMP_DIR}/${USERNAME}.csr" \
  -subj "$SUBJECT"

# Cross-platform base64 encoding (works on both Linux and macOS)
CSR_B64=$(base64 < "${TMP_DIR}/${USERNAME}.csr" | tr -d '\n')

echo "2. Submitting and approving Kubernetes CSR '${CSR_NAME}'..."
kubectl delete csr "$CSR_NAME" --ignore-not-found >/dev/null

cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: ${CSR_NAME}
spec:
  request: ${CSR_B64}
  signerName: kubernetes.io/kube-apiserver-client
  expirationSeconds: 8640000 # 100 days
  usages:
  - client auth
EOF

kubectl certificate approve "$CSR_NAME" >/dev/null

# Wait briefly for the controller manager to populate the signed certificate
CERT_B64=""
for i in {1..10}; do
  CERT_B64=$(kubectl get csr "$CSR_NAME" -o jsonpath='{.status.certificate}')
  if [ -n "$CERT_B64" ]; then
    break
  fi
  sleep 1
done

if [ -z "$CERT_B64" ]; then
  echo "Error: Timed out waiting for certificate to be signed."
  exit 1
fi

echo "$CERT_B64" | base64 -d > "${TMP_DIR}/${USERNAME}.crt"

echo "3. Building standalone kubeconfig '${KUBECONFIG_FILE}'..."
CLUSTER_NAME=$(kubectl config view --minify -o jsonpath='{.clusters[0].name}')
SERVER_URL=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' \
  | base64 -d > "${TMP_DIR}/ca.crt"

kubectl config --kubeconfig="$KUBECONFIG_FILE" set-cluster "$CLUSTER_NAME" \
  --server="$SERVER_URL" \
  --certificate-authority="${TMP_DIR}/ca.crt" \
  --embed-certs=true >/dev/null

kubectl config --kubeconfig="$KUBECONFIG_FILE" set-credentials "$USERNAME" \
  --client-certificate="${TMP_DIR}/${USERNAME}.crt" \
  --client-key="${TMP_DIR}/${USERNAME}.key" \
  --embed-certs=true >/dev/null

kubectl config --kubeconfig="$KUBECONFIG_FILE" set-context "${USERNAME}-context" \
  --cluster="$CLUSTER_NAME" \
  --namespace="$DEFAULT_NS" \
  --user="$USERNAME" >/dev/null

kubectl config --kubeconfig="$KUBECONFIG_FILE" use-context "${USERNAME}-context" >/dev/null

# Clean up the CSR object from the cluster API
kubectl delete csr "$CSR_NAME" >/dev/null

echo "Success! Created '${KUBECONFIG_FILE}' with default namespace '${DEFAULT_NS}'."
```

#### How to Run

```shell
chmod +x create-k8s-user.sh

# Example 1: Single group with 'dev' as the default namespace
./create-k8s-user.sh alice dev-team dev

# Example 2: Multiple groups with 'dev' as the default namespace
./create-k8s-user.sh bob dev-team,cluster-viewers dev
```
