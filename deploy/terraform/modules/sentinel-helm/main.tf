# SENTINEL Helm Chart Deployment Module
# Deploys the SENTINEL platform onto an existing EKS cluster using the Helm chart
# ---
# Usage:
#   module "sentinel_helm" {
#     source         = "./modules/sentinel-helm"
#     environment    = "production"
#     eks_cluster    = module.eks
#     postgres_host  = aws_db_instance.postgres.endpoint
#     redis_host     = aws_elasticache_cluster.redis.cache_nodes[0].address
#     kafka_brokers  = aws_msk_cluster.kafka.bootstrap_brokers
#     s3_bucket      = aws_s3_bucket.sentinel.id
#   }

terraform {
  required_version = ">= 1.5"
  required_providers {
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.0"
    }
  }
}

# ============================================================
# Helm Release — SENTINEL Platform
# ============================================================
resource "helm_release" "sentinel" {
  name             = "sentinel-${var.environment}"
  namespace        = "sentinel-system"
  create_namespace = true

  chart      = var.chart_path != "" ? var.chart_path : "${path.module}/../../../helm/sentinel"
  repository = var.chart_repository
  version    = var.chart_version

  timeout          = var.deploy_timeout
  cleanup_on_fail  = true
  force_update     = true
  recreate_pods    = var.environment == "production" ? false : true
  wait             = true
  wait_for_jobs    = true
  dependency_update = true

  # ==========================================================
  # Global settings
  # ==========================================================
  set {
    name  = "global.environment"
    value = var.environment
  }

  set {
    name  = "global.imageTag"
    value = var.image_tag
  }

  # ==========================================================
  # Infrastructure endpoints from Terraform outputs
  # ==========================================================
  set {
    name  = "postgresql.enabled"
    value = var.manage_postgres ? false : var.postgresql_enabled
  }

  set {
    name  = "redis.enabled"
    value = var.manage_redis ? false : var.redis_enabled
  }

  set {
    name  = "kafka.enabled"
    value = var.manage_kafka ? false : var.kafka_enabled
  }

  # When using managed AWS services, pass connection details via apiGateway.extraEnv
  # These are appended to the hardcoded env vars in the deployment template
  dynamic "set" {
    for_each = var.manage_postgres ? [1] : []
    content {
      name  = "apiGateway.extraEnv[0].name"
      value = "DATABASE_URL"
    }
  }

  dynamic "set" {
    for_each = var.manage_postgres ? [1] : []
    content {
      name  = "apiGateway.extraEnv[0].value"
      value = "postgresql://sentinel:${var.db_password}@${var.postgres_host}:5432/sentinel"
    }
  }

  dynamic "set" {
    for_each = var.manage_redis ? [1] : []
    content {
      name  = "apiGateway.extraEnv[1].name"
      value = "REDIS_URL"
    }
  }

  dynamic "set" {
    for_each = var.manage_redis ? [1] : []
    content {
      name  = "apiGateway.extraEnv[1].value"
      value = "redis://:${var.redis_password}@${var.redis_host}:6379"
    }
  }

  dynamic "set" {
    for_each = var.manage_kafka ? [1] : []
    content {
      name  = "apiGateway.extraEnv[2].name"
      value = "KAFKA_BROKERS"
    }
  }

  dynamic "set" {
    for_each = var.manage_kafka ? [1] : []
    content {
      name  = "apiGateway.extraEnv[2].value"
      value = var.kafka_brokers
    }
  }

  # ==========================================================
  # Module toggles
  # ==========================================================
  set {
    name  = "networkDetection.enabled"
    value = var.network_detection_enabled
  }

  set {
    name  = "mlEngine.enabled"
    value = var.ml_engine_enabled
  }

  set {
    name  = "siem.enabled"
    value = var.siem_enabled
  }

  set {
    name  = "vulnerabilityScanner.enabled"
    value = var.vuln_scanner_enabled
  }

  set {
    name  = "threatIntelligence.enabled"
    value = var.threat_intel_enabled
  }

  set {
    name  = "soar.enabled"
    value = var.soar_enabled
  }

  set {
    name  = "forensics.enabled"
    value = var.forensics_enabled
  }

  set {
    name  = "monitoring.enabled"
    value = var.monitoring_enabled
  }

  # ==========================================================
  # GPU support toggle
  # ==========================================================
  set {
    name  = "mlEngine.gpuEnabled"
    value = var.gpu_enabled
  }

  # ==========================================================
  # Secret overrides (use AWS Secrets Manager in production)
  # ==========================================================
  set_sensitive {
    name  = "secrets.dbPassword"
    value = var.db_password
  }

  set_sensitive {
    name  = "secrets.jwtSecret"
    value = var.jwt_secret
  }

  set_sensitive {
    name  = "secrets.apiKey"
    value = var.api_key
  }

  set_sensitive {
    name  = "secrets.redisPassword"
    value = var.redis_password
  }

  # ==========================================================
  # Ingress hostname
  # ==========================================================
  set {
    name  = "ingress.host"
    value = var.ingress_host
  }
}

# ============================================================
# Optional: Install cert-manager ClusterIssuer for TLS
# ============================================================
resource "helm_release" "cert_manager" {
  count = var.enable_cert_manager ? 1 : 0

  name             = "cert-manager"
  namespace        = "cert-manager"
  create_namespace = true

  repository = "https://charts.jetstack.io"
  chart      = "cert-manager"
  version    = "1.15.0"

  set {
    name  = "installCRDs"
    value = "true"
  }
}

resource "kubernetes_manifest" "cluster_issuer" {
  count = var.enable_cert_manager ? 1 : 0

  manifest = {
    apiVersion = "cert-manager.io/v1"
    kind       = "ClusterIssuer"
    metadata = {
      name = "sentinel-letsencrypt"
    }
    spec = {
      acme = {
        server          = "https://acme-v02.api.letsencrypt.org/directory"
        email           = var.acme_email
        privateKeySecretRef = {
          name = "sentinel-letsencrypt-key"
        }
        solvers = [
          {
            http01 = {
              ingress = {
                class = "nginx"
              }
            }
          }
        ]
      }
    }
  }

  depends_on = [helm_release.cert_manager]
}
