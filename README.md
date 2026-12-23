https://github.com/AdhamElmahallawi/devsecops-fintech-k8s-pipeline/actions/workflows/devsecops-pipeline.yml/badge.svg
# Cloud-Native Payment Microservice — Automated DevSecOps & Compliance Pipeline

An end-to-end **DevSecOps** reference architecture for a containerized payment-validation microservice (`Flask` + `Kubernetes` + `Istio` + `HashiCorp Vault` + `Falco`), automating shift-left security gates in **GitHub Actions** and mapping every technical control directly to **PCI DSS v4.0.1** and **SOC 2 Trust Services Criteria**.

## Architecture & Automated Security Pipeline

1. **Developer Workstation:** `.talismanrc` / pre-commit secret prevention before code leaves local machines.
2. **Secret Scanning (Gitleaks):** Scans commit history on every push/PR for exposed credentials or API tokens.
3. **Unit Tests & Coverage (Pytest):** Enforces >= 80% code coverage and verifies defensive HTTP response headers.
4. **SAST (Semgrep):** Static analysis on application source code for injection, unsafe deserialization, and OWASP Top 10 flaws.
5. **Policy-as-Code (OPA Conftest & Kubesec):** Validates `Dockerfile` and `k8s/deployment.yaml` against custom Rego policies (`non-root`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, CPU/memory limits) and enforces a Kubesec score > 1.
6. **Container Vulnerability Scanning (Trivy):** Builds the hardened image and blocks promotion on unfixed `CRITICAL` OS or Python library CVEs.
7. **Isolated DAST (OWASP ZAP Baseline):** Launches the container with `--read-only --tmpfs /tmp` and runs passive runtime security checks against live HTTP endpoints.
8. **Kubernetes Runtime & Zero-Trust Hardening (`k8s/`):**
   - `k8s/deployment.yaml`: Non-root UID `10001`, `readOnlyRootFilesystem: true`, `emptyDir` mounted at `/tmp`, `RuntimeDefault` seccomp, dropped Linux capabilities (`ALL`), and **HashiCorp Vault Agent Injector** annotations (`secret/data/payments-api`).
   - `k8s/network-policy.yaml`: Default-deny pod segmentation restricting ingress to `istio-system` and egress to `vault` + DNS.
   - `k8s/istio-security.yaml`: Mesh `PeerAuthentication` (`STRICT` mTLS) + `Gateway` / `VirtualService` exposing only `/health` and `/api/v1/validate-transaction`.
   - `k8s/falco-custom-rules.yaml`: Runtime syscall detection alerting on interactive shells spawned in `payments-prod`.

## Before vs. After Security Remediations

| Finding | Insecure Baseline ("Before") | Hardened Implementation ("After") |
| :--- | :--- | :--- |
| **Root container execution** | Default UID `0` inside Docker and Kubernetes Pod | Dedicated UID `10001` in `Dockerfile` + `runAsNonRoot: true`, `capabilities.drop: ["ALL"]`, `allowPrivilegeEscalation: false` |
| **Writable root filesystem crash** | Enabling `readOnlyRootFilesystem: true` breaks Gunicorn worker temp files | Mounted ephemeral `emptyDir` at `/tmp` with `--worker-tmp-dir /tmp` (verified in CI via `--read-only --tmpfs /tmp`) |
| **Missing HTTP security headers (ZAP)** | Default Flask responses lacked `X-Content-Type-Options`, `X-Frame-Options`, `CSP` | Global `@app.after_request` middleware enforcing `nosniff`, `DENY`, `default-src 'none'`, and `no-store` |
| **Plaintext pod-to-pod traffic** | Default Kubernetes HTTP traffic between microservices | Istio `PeerAuthentication` set to `STRICT` mTLS + `NetworkPolicy` ingress/egress allowlisting |
| **Hardcoded or Base64 K8s Secrets** | Plaintext env vars or static Base64 Kubernetes Secrets in Git | HashiCorp Vault Agent Injector annotations pulling short-lived secrets into `/vault/secrets/app-config` via `TokenReview` |

## Compliance Control Mapping (PCI DSS v4.0.1 & SOC 2)

| Automated Control | Tool / Manifest | PCI DSS v4.0.1 | SOC 2 TSC |
| :--- | :--- | :--- | :--- |
| **Secret Leak Prevention** | Gitleaks / Talisman | Req 6.2.4, Req 8.6 | CC6.1, CC8.1 |
| **Static Code & Dependency Analysis** | Semgrep, Trivy (OS + Library) | Req 6.3.1, Req 6.3.2, Req 6.2.4 | CC7.1, CC8.1 |
| **Hardened Image & Manifest Gates** | OPA Conftest, Kubesec | Req 2.2.1, Req 6.5.1 | CC6.1, CC8.1 |
| **Dynamic Runtime Testing (DAST)** | OWASP ZAP Baseline | Req 6.2.4, Req 11.3 | CC7.1, CC8.1 |
| **Network Segmentation & Encryption in Transit** | K8s `NetworkPolicy`, Istio `STRICT` mTLS | Req 1.2, Req 1.3, Req 4.2.1 | CC6.6, CC6.7 |
| **Centralized Secrets & Key Management** | HashiCorp Vault Agent Injector | Req 3.6, Req 8.6 | CC6.1, CC6.2 |
| **Runtime Intrusion & Anomaly Detection** | Falco Custom Rules | Req 10.2, Req 11.5 | CC7.2, CC7.3 |

## Quick Start (Push & Trigger Live GitHub Actions)

```bash
# 1. Initialize and push to a new public GitHub repository
git init -b main
git add .
git commit -m "Initial hardened DevSecOps payment microservice"
git remote add origin https://github.com/AdhamElmahallawi/devsecops-fintech-k8s-pipeline.git
git push -u origin main
```

Open the **Actions** tab on GitHub to watch all 5 security jobs execute automatically.

### Demo a Real Failing Gate (Great for Portfolio Screenshots)
1. Create a branch (`git checkout -b demo/fail-policy-gate`), remove `USER 10001:10001` from `Dockerfile` or change `runAsNonRoot: true` to `false` in `k8s/deployment.yaml`, and open a Pull Request.
2. Screenshot the blocked PR check in **4. Policy-as-Code (OPA Conftest & Kubesec)**.
3. Restore the hardened setting, push the fix, and screenshot the green check—showing recruiters real shift-left enforcement in action.
