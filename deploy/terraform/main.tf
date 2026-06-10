# SENTINEL Platform — Terraform Infrastructure
# Provisions: EKS/GKE/AKS, RDS (PostgreSQL), ElastiCache (Redis), MSK (Kafka), S3/MinIO
# ---
# Usage:
#   terraform init
#   terraform plan -var-file=environments/prod.tfvars
#   terraform apply

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.0"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.0"
    }
  }
  backend "s3" {
    bucket         = "sentinel-terraform-state"
    key            = "sentinel/terraform.tfstate"
    region         = "ap-south-1"
    encrypt        = true
    dynamodb_table = "sentinel-terraform-locks"
  }
}

# ============================================================
# Provider Configuration
# ============================================================
provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "SENTINEL"
      Environment = var.environment
      ManagedBy   = "Terraform"
      Owner       = "SecurityTeam"
    }
  }
}

provider "kubernetes" {
  host                   = module.eks.cluster_endpoint
  cluster_ca_certificate = base64decode(module.eks.cluster_certificate_authority_data)
  exec {
    api_version = "client.authentication.k8s.io/v1beta1"
    command     = "aws"
    args        = ["eks", "get-token", "--cluster-name", module.eks.cluster_name]
  }
}

provider "helm" {
  kubernetes {
    host                   = module.eks.cluster_endpoint
    cluster_ca_certificate = base64decode(module.eks.cluster_certificate_authority_data)
    exec {
      api_version = "client.authentication.k8s.io/v1beta1"
      command     = "aws"
      args        = ["eks", "get-token", "--cluster-name", module.eks.cluster_name]
    }
  }
}

# ============================================================
# VPC & Networking
# ============================================================
module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "5.5.0"

  name = "sentinel-${var.environment}-vpc"
  cidr = var.vpc_cidr

  azs             = var.availability_zones
  private_subnets = var.private_subnet_cidrs
  public_subnets  = var.public_subnet_cidrs

  enable_nat_gateway   = true
  enable_vpn_gateway   = var.environment == "production" ? true : false
  enable_dns_hostnames = true

  tags = {
    Environment = var.environment
    Service     = "networking"
  }
}

# ============================================================
# EKS Cluster
# ============================================================
module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "20.8.4"

  cluster_name    = "sentinel-${var.environment}"
  cluster_version = "1.28"

  cluster_endpoint_public_access = var.environment != "production"

  vpc_id     = module.vpc.vpc_id
  subnet_ids = module.vpc.private_subnets

  # Node groups
  eks_managed_node_groups = {
    sentinel-core = {
      desired_size = var.eks_node_desired_size
      min_size     = var.eks_node_min_size
      max_size     = var.eks_node_max_size

      instance_types = var.eks_instance_types
      capacity_type  = "ON_DEMAND"

      labels = {
        "sentinel.io/node-type" = "core"
      }

      tags = {
        "k8s.io/cluster-autoscaler/enabled" = "true"
      }
    }

    sentinel-gpu = {
      desired_size = var.environment == "production" ? 2 : 0
      min_size     = 0
      max_size     = 4

      instance_types = ["p3.2xlarge"]  # GPU instances for ML
      capacity_type  = "SPOT"

      labels = {
        "sentinel.io/node-type" = "gpu"
        "nvidia.com/gpu"        = "true"
      }
    }
  }

  node_security_group_additional_rules = {
    ingress_allow_pcap = {
      description = "Allow packet capture traffic"
      protocol    = "-1"
      from_port   = 0
      to_port     = 0
      type        = "ingress"
      cidr_blocks = [var.vpc_cidr]
    }
  }
}

# ============================================================
# RDS PostgreSQL — SIEM & Platform Database
# ============================================================
resource "aws_db_instance" "postgres" {
  identifier = "sentinel-${var.environment}-postgres"

  engine         = "postgres"
  engine_version = "16.3"
  instance_class = var.postgres_instance_class

  db_name  = "sentinel"
  username = "sentinel"
  password = random_password.db_password.result

  allocated_storage     = var.postgres_storage_gb
  max_allocated_storage = var.postgres_max_storage_gb
  storage_type          = "gp3"
  storage_encrypted     = true

  vpc_security_group_ids = [module.eks.cluster_security_group_id]
  db_subnet_group_name   = aws_db_subnet_group.sentinel.name

  backup_retention_period = var.environment == "production" ? 30 : 7
  backup_window           = "03:00-04:00"
  maintenance_window      = "sun:04:00-sun:05:00"

  deletion_protection = var.environment == "production"
  skip_final_snapshot = var.environment != "production"

  tags = {
    Service = "database"
  }
}

resource "random_password" "db_password" {
  length  = 24
  special = false
}

resource "aws_db_subnet_group" "sentinel" {
  name       = "sentinel-${var.environment}-db-subnet"
  subnet_ids = module.vpc.private_subnets
}

# ============================================================
# ElastiCache Redis — Caching & Session Store
# ============================================================
resource "aws_elasticache_cluster" "redis" {
  cluster_id = "sentinel-${var.environment}-redis"

  engine         = "redis"
  engine_version = "7.1"
  node_type      = var.redis_node_type
  num_cache_nodes = var.redis_node_count

  parameter_group_name = "default.redis7"
  port                 = 6379

  subnet_group_name = aws_elasticache_subnet_group.sentinel.name
  security_group_ids = [aws_security_group.redis.id]

  tags = {
    Service = "cache"
  }
}

resource "aws_elasticache_subnet_group" "sentinel" {
  name       = "sentinel-${var.environment}-redis-subnet"
  subnet_ids = module.vpc.private_subnets
}

resource "aws_security_group" "redis" {
  name        = "sentinel-${var.environment}-redis-sg"
  description = "Redis access from EKS"
  vpc_id      = module.vpc.vpc_id

  ingress {
    from_port       = 6379
    to_port         = 6379
    protocol        = "tcp"
    security_groups = [module.eks.cluster_security_group_id]
  }
}

# ============================================================
# MSK Kafka — Message Bus
# ============================================================
resource "aws_msk_cluster" "kafka" {
  cluster_name = "sentinel-${var.environment}-kafka"
  kafka_version = "3.5.1"

  number_of_broker_nodes = var.kafka_broker_count

  broker_node_group_info {
    instance_type   = var.kafka_instance_type
    client_subnets  = module.vpc.private_subnets
    security_groups = [aws_security_group.kafka.id]

    storage_info {
      ebs_storage_info {
        volume_size = var.kafka_storage_gb_per_broker
      }
    }
  }

  tags = {
    Service = "messaging"
  }
}

resource "aws_security_group" "kafka" {
  name        = "sentinel-${var.environment}-kafka-sg"
  description = "Kafka access from EKS"
  vpc_id      = module.vpc.vpc_id

  ingress {
    from_port       = 9092
    to_port         = 9092
    protocol        = "tcp"
    security_groups = [module.eks.cluster_security_group_id]
  }
}

resource "aws_msk_configuration" "config" {
  kafka_versions = ["3.5.1"]
  name           = "sentinel-${var.environment}-kafka-config"

  server_properties = <<PROPERTIES
auto.create.topics.enable = true
default.replication.factor = 3
min.insync.replicas = 2
num.io.threads = 8
num.network.threads = 5
log.retention.hours = 168
PROPERTIES
}

# ============================================================
# S3 Bucket — PCAP Storage & Forensic Artifacts
# ============================================================
resource "aws_s3_bucket" "sentinel" {
  bucket = "sentinel-${var.environment}-${data.aws_caller_identity.current.account_id}"

  tags = {
    Service = "storage"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "sentinel" {
  bucket = aws_s3_bucket.sentinel.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "sentinel" {
  bucket = aws_s3_bucket.sentinel.id
  versioning_configuration {
    status = var.environment == "production" ? "Enabled" : "Suspended"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "sentinel" {
  bucket = aws_s3_bucket.sentinel.id

  rule {
    id     = "pcap-retention"
    status = "Enabled"

    filter {
      prefix = "pcap/"
    }
    expiration {
      days = 7
    }
  }

  rule {
    id     = "evidence-retention"
    status = "Enabled"

    filter {
      prefix = "evidence/"
    }
    expiration {
      days = 365
    }
  }
}

data "aws_caller_identity" "current" {}

# ============================================================
# IAM Roles & Policies
# ============================================================
resource "aws_iam_role" "sentinel_sniffer" {
  name = "sentinel-${var.environment}-sniffer-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ec2.amazonaws.com"
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "sentinel_sniffer" {
  name = "sentinel-${var.environment}-sniffer-policy"
  role = aws_iam_role.sentinel_sniffer.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "s3:PutObject",
          "s3:GetObject",
          "kafka:DescribeCluster",
          "kafka:GetBootstrapBrokers",
        ]
        Resource = [
          aws_s3_bucket.sentinel.arn,
          "${aws_s3_bucket.sentinel.arn}/*",
          aws_msk_cluster.kafka.arn,
        ]
      }
    ]
  })
}

# ============================================================
# Outputs
# ============================================================
output "eks_cluster_endpoint" {
  value = module.eks.cluster_endpoint
}

output "eks_cluster_name" {
  value = module.eks.cluster_name
}

output "postgres_endpoint" {
  value = aws_db_instance.postgres.endpoint
}

output "redis_endpoint" {
  value = aws_elasticache_cluster.redis.cache_nodes[0].address
}

output "kafka_bootstrap_brokers" {
  value = aws_msk_cluster.kafka.bootstrap_brokers
}

output "s3_bucket" {
  value = aws_s3_bucket.sentinel.id
}
