# SENTINEL CI/CD — Secrets Management

This document lists all secrets required by the SENTINEL CI/CD pipelines and how to configure them in GitHub.

---

## Required Secrets

Configure these in your GitHub repository: **Settings → Secrets and variables → Actions**

| Secret Name | Required By | Description | Example Value |
|---|---|---|---|
| `ARGOCD_AUTH_TOKEN` | GitOps Deploy | ArgoCD API token for app sync | `argocd-token-xxxxx` |
| `REGISTRY_URL` | GitOps Deploy | Container registry hostname | `ghcr.io` (default) |
| `DOCKER_USERNAME` | Docker Build | Registry username | `${{ github.actor }}` |
| `DOCKER_PASSWORD` | Docker Build | Registry token/password | `ghp_xxxxxx` |
| `SLACK_WEBHOOK` | CI Pipeline | Slack notification webhook URL | `https://hooks.slack.com/...` |

### ArgoCD Auth Token Setup

1. Log in to ArgoCD CLI:
   ```bash
   argocd login argocd.sentinel.platform.local --grpc-web
   ```
2. Generate a token for CI:
   ```bash
   argocd account generate-token --account ci-bot
   ```
3. Add the token as `ARGOCD_AUTH_TOKEN` in GitHub secrets.

### Container Registry Setup

If using GitHub Container Registry (default):
- No additional setup needed — `GITHUB_TOKEN` is auto-generated
- Ensure `WRITE_PACKAGES` permission is enabled: **Settings → Actions → General → Workflow permissions**

If using Docker Hub or ECR:
- Set `REGISTRY_URL` to your registry hostname
- Add `DOCKER_USERNAME` and `DOCKER_PASSWORD` secrets

---

## Local Development Secrets

For local development, copy `.env.example` to `.env` and fill in values:

```bash
cp .env.example .env
# Edit .env with local values (never commit this file)
```

The `.env` file is already in `.gitignore` — it will not be committed.

---

## Production Secrets (AWS Secrets Manager)

For production deployments via Terraform, secrets are managed through AWS Secrets Manager:

| Secret Name | Environment Variable |
|---|---|
| `sentinel/production/db_password` | `TF_VAR_db_password` |
| `sentinel/production/jwt_secret` | `TF_VAR_jwt_secret` |
| `sentinel/production/api_key` | `TF_VAR_api_key` |
| `sentinel/production/redis_password` | `TF_VAR_redis_password` |

### Terraform Secrets Injection

```bash
# Export as environment variables (Terraform auto-reads TF_VAR_*)
export TF_VAR_db_password=$(aws secretsmanager get-secret-value \
  --secret-id sentinel/production/db_password \
  --query SecretString --output text)

# Run Terraform
cd deploy/terraform
terraform plan -var-file=environments/prod.tfvars
```

---

## Secrets Rotation Policy

| Secret Type | Rotation Frequency | Method |
|---|---|---|
| ArgoCD token | Every 90 days | Re-generate via ArgoCD CLI |
| JWT secret | Every 180 days | Update in AWS Secrets Manager |
| Database password | Annually | RDS rotation + Terraform apply |
| API keys | As needed | Regenerate and update secrets |
