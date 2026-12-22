# EKS IRSA (IAM Roles for Service Accounts) & OIDC Federation

**Doc ID:** `K8S-003` | **Topic:** Kubernetes & Cloud | **Updated:** Dec 2026

---

## Core Security Principles

* **Principle of Least Privilege:** Permissions are scoped directly to individual Kubernetes ServiceAccounts rather than shared across all pods on an EC2 worker node instance profile.
* **Credential Isolation:** Pods never store static IAM access keys or long-lived secrets; they receive short-lived, auto-rotated OIDC tokens scoped to their specific namespace and identity.
* **Audit Logs:** AWS CloudTrail records the exact Kubernetes ServiceAccount (`sub` claim) alongside the assumed IAM Role session name for end-to-end workload attribution.

---

## 1. OIDC Identity Provider & Trust Architecture

When an Amazon EKS cluster is created, it exposes an **OpenID Connect (OIDC)** discovery endpoint (`issuer` URL) and public signing keys (JWKS), allowing it to act as a federated Identity Provider (IdP).

1. **IAM OIDC Identity Provider:** In AWS IAM, register the EKS cluster's OIDC issuer URL as an external Identity Provider so AWS STS trusts JWTs signed by the cluster's private key.
2. **Projected ServiceAccount Token:** Every Pod associated with a ServiceAccount receives a projected JWT token signed by the Kubernetes cluster private key, which acts as a valid OIDC token.
3. **Direct STS Verification:** The Pod **never** communicates directly with IAM. Instead, the AWS SDK inside the Pod sends the JWT directly to the AWS STS endpoint via `sts:AssumeRoleWithWebIdentity`. STS verifies the token signature cryptographically against the cluster's OIDC discovery endpoint (JWKS), while IAM serves solely as the configuration store for Role permissions and Trust Policies.

---

## 2. IAM Role Trust Policy & ServiceAccount Configuration

### IAM Role Trust Relationship Conditions
When creating an IAM Role for a Pod, configure its **Trust Policy** with the EKS OIDC provider as the `Federated` principal and `sts:AssumeRoleWithWebIdentity` as the action, guarded by two strict `StringEquals` conditions:

* **Audience (`:aud`):** Must equal `sts.amazonaws.com` to ensure only tokens intended for AWS STS consumption are accepted (preventing token replay from other OIDC relying parties).
* **Subject (`:sub`):** Must match `system:serviceaccount:<NAMESPACE>:<SERVICE_ACCOUNT>` to pin the IAM role exclusively to a single Kubernetes ServiceAccount in a specific namespace.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::<ACCOUNT_ID>:oidc-provider/oidc.eks.<REGION>.amazonaws.com/id/<OIDC_ID>"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "oidc.eks.<REGION>.amazonaws.com/id/<OIDC_ID>:aud": "sts.amazonaws.com",
          "oidc.eks.<REGION>.amazonaws.com/id/<OIDC_ID>:sub": "system:serviceaccount:default:my-app-sa"
        }
      }
    }
  ]
}
```

### Kubernetes ServiceAccount Annotation & Mutating Webhook
Annotate the Kubernetes ServiceAccount with `eks.amazonaws.com/role-arn` pointing to the IAM Role ARN:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: my-app-sa
  namespace: default
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::<ACCOUNT_ID>:role/my-app-irsa-role
```

When a Pod is scheduled using this ServiceAccount, the **EKS Pod Identity Webhook** mutates the Pod specification to inject:

* `AWS_ROLE_ARN`: The ARN of the target IAM role.
* `AWS_WEB_IDENTITY_TOKEN_FILE`: Path to the mounted token (`/var/run/secrets/eks.amazonaws.com/serviceaccount/token`).
* **Projected Volume Mount:** Instructs the `kubelet` to dynamically request a short-lived, bound OIDC JWT via the `TokenRequest` API with `aud` set to `sts.amazonaws.com` and automatically rotate it before expiration.

> **Note:** Because `kubelet` mounts this token directly into the Pod as a memory-backed projected volume (`/var/run/secrets/eks.amazonaws.com/serviceaccount/token`), no traditional `Secret` object is created in the namespace.

### Decoded Projected JWT Payload Example
Inspecting the decoded payload of the mounted JWT reveals the exact claims validated by AWS STS:

```json
{
  "iss": "https://oidc.eks.<REGION>.amazonaws.com/id/<OIDC_ID>",
  "sub": "system:serviceaccount:default:my-app-sa",
  "aud": "sts.amazonaws.com",
  "exp": 1782345600,
  "iat": 1782342000,
  "kubernetes.io": {
    "namespace": "default",
    "serviceaccount": {
      "name": "my-app-sa",
      "uid": "a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d"
    }
  }
}
```

---

## 3. End-to-End Authentication Request Flow

1. **SDK Credential Provider Activation:** When application code invokes any AWS API, the AWS SDK detects `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE` and activates its Web Identity Token credential provider.
2. **JWT Extraction:** The SDK reads the raw JWT string from the projected volume mount containing the three core claims: `iss` (cluster OIDC issuer), `aud` (`sts.amazonaws.com`), and `sub` (`system:serviceaccount:<namespace>:<sa>`).
3. **STS Web Identity Exchange:** The SDK sends an HTTPS `POST` request to AWS STS calling `AssumeRoleWithWebIdentity`, passing `RoleArn` and `WebIdentityToken`.
4. **Cryptographic & Policy Verification:**
   * STS inspects the `iss` claim and fetches the cluster's public JWKS keys from the OIDC discovery endpoint.
   * STS verifies the JWT signature (RSA/ECDSA) and checks `exp` / `iat` timestamps to ensure the token is active.
   * STS validates that `aud` and `sub` match the conditions defined in the IAM Role's Trust Policy.
5. **Temporary Credential Caching:** Once all checks pass, STS returns temporary security credentials (`AccessKeyId`, `SecretAccessKey`, `SessionToken`, and `Expiration`, typically valid for **1 hour**). The SDK caches these credentials in memory and automatically refreshes them via STS before expiry—the Pod never touches permanent IAM credentials.

---

## 4. Cross-Account Access Flow (Role Chaining to Account B)

When a workload running in **Account A** needs to access resources (such as an S3 bucket) in **Account B**, chain `sts:AssumeRole` on top of the IRSA credentials:

1. **Base Identity (Role A):** Using the temporary IRSA credentials obtained for **IAM Role A** in Account A, the application instantiates an AWS STS client.
2. **Cross-Account `AssumeRole` Call:** The application calls `sts:AssumeRole` targeting the ARN of **IAM Role B** in Account B (`arn:aws:iam::<ACCOUNT_B_ID>:role/TargetCrossAccountRole`).
3. **Account B Trust Evaluation:** AWS STS evaluates **IAM Role B's Trust Policy** to verify that `arn:aws:iam::<ACCOUNT_A_ID>:role/my-app-irsa-role` is explicitly permitted to assume it.
4. **Target Credential Issuance:** Upon verification, STS issues a second set of temporary credentials scoped to **IAM Role B** in Account B.
5. **Resource Access:** The application uses Role B's temporary credentials to instantiate a service client (e.g., `S3Client`) and access the target S3 bucket in Account B.

