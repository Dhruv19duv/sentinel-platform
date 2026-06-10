# SENTINEL Helm Module — Variables

variable "environment" {
  description = "Deployment environment (dev, staging, production)"
  type        = string
  validation {
    condition     = contains(["dev", "staging", "production"], var.environment)
    error_message = "Environment must be one of: dev, staging, production"
  }
}

variable "image_tag" {
  description = "Container image tag to deploy"
  type        = string
  default     = "latest"
}

variable "chart_path" {
  description = "Path to the Helm chart (overrides repository/version if set)"
  type        = string
  default     = ""
}

variable "chart_repository" {
  description = "Helm chart repository URL"
  type        = string
  default     = ""
}

variable "chart_version" {
  description = "Helm chart version"
  type        = string
  default     = ""
}

variable "deploy_timeout" {
  description = "Timeout in seconds for Helm deployment"
  type        = number
  default     = 600
}

# Managed service flags
variable "manage_postgres" {
  description = "Set true when using Terraform-managed RDS instead of Bitnami chart"
  type        = bool
  default     = true
}

variable "manage_redis" {
  description = "Set true when using Terraform-managed ElastiCache instead of Bitnami chart"
  type        = bool
  default     = true
}

variable "manage_kafka" {
  description = "Set true when using Terraform-managed MSK instead of Bitnami chart"
  type        = bool
  default     = true
}

# Internal infrastructure flags for Bitnami charts
variable "postgresql_enabled" {
  description = "Enable Bitnami PostgreSQL sub-chart (set to false when using RDS)"
  type        = bool
  default     = false
}

variable "redis_enabled" {
  description = "Enable Bitnami Redis sub-chart (set to false when using ElastiCache)"
  type        = bool
  default     = false
}

variable "kafka_enabled" {
  description = "Enable Bitnami Kafka sub-chart (set to false when using MSK)"
  type        = bool
  default     = false
}

# Connection endpoints (from Terraform-managed infrastructure)
variable "postgres_host" {
  description = "RDS PostgreSQL endpoint"
  type        = string
  default     = ""
}

variable "redis_host" {
  description = "ElastiCache Redis endpoint"
  type        = string
  default     = ""
}

variable "kafka_brokers" {
  description = "MSK Kafka bootstrap brokers string"
  type        = string
  default     = ""
}

# Module toggles
variable "network_detection_enabled" {
  description = "Enable network threat detection module"
  type        = bool
  default     = true
}

variable "ml_engine_enabled" {
  description = "Enable ML anomaly detection engine"
  type        = bool
  default     = true
}

variable "siem_enabled" {
  description = "Enable SIEM log intelligence module"
  type        = bool
  default     = true
}

variable "vuln_scanner_enabled" {
  description = "Enable vulnerability scanner module"
  type        = bool
  default     = true
}

variable "threat_intel_enabled" {
  description = "Enable threat intelligence module"
  type        = bool
  default     = true
}

variable "soar_enabled" {
  description = "Enable SOAR incident response module"
  type        = bool
  default     = true
}

variable "forensics_enabled" {
  description = "Enable digital forensics module"
  type        = bool
  default     = true
}

variable "monitoring_enabled" {
  description = "Enable Prometheus + Grafana monitoring"
  type        = bool
  default     = true
}

variable "gpu_enabled" {
  description = "Enable GPU node scheduling for ML engine"
  type        = bool
  default     = false
}

# Secrets
variable "db_password" {
  description = "PostgreSQL database password"
  type        = string
  sensitive   = true
}

variable "jwt_secret" {
  description = "JWT signing secret"
  type        = string
  sensitive   = true
}

variable "api_key" {
  description = "SENTINEL API key"
  type        = string
  sensitive   = true
  default     = ""
}

variable "redis_password" {
  description = "Redis password"
  type        = string
  sensitive   = true
  default     = ""
}

# Ingress
variable "ingress_host" {
  description = "Ingress hostname for the SENTINEL dashboard"
  type        = string
  default     = "sentinel.platform.local"
}

# Cert-Manager
variable "enable_cert_manager" {
  description = "Install cert-manager and create Let's Encrypt ClusterIssuer"
  type        = bool
  default     = false
}

variable "acme_email" {
  description = "Email for Let's Encrypt ACME registration"
  type        = string
  default     = "security@sentinel-platform.io"
}
