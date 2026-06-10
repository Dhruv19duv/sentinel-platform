# SENTINEL Platform — Production Environment
# High-availability, performance-optimized, compliant
# ──────────────────────────────────────────────────────────

environment = "production"

aws_region = "ap-south-1"

# VPC — full HA with 3 AZs, VPN
vpc_cidr              = "10.0.0.0/16"
availability_zones    = ["ap-south-1a", "ap-south-1b", "ap-south-1c"]
private_subnet_cidrs  = ["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"]
public_subnet_cidrs   = ["10.0.101.0/24", "10.0.102.0/24", "10.0.103.0/24"]

# EKS — production nodes with GPU support
eks_node_desired_size = 5
eks_node_min_size     = 3
eks_node_max_size     = 20
eks_instance_types    = ["m6i.2xlarge", "m6i.xlarge"]  # + p3.2xlarge for GPU nodes

# RDS PostgreSQL — production grade
postgres_instance_class = "db.r6g.large"
postgres_storage_gb     = 500
postgres_max_storage_gb = 5000

# ElastiCache Redis — HA with replicas
redis_node_type  = "cache.r6g.large"
redis_node_count = 3

# MSK Kafka — 3 brokers with larger storage
kafka_broker_count          = 3
kafka_instance_type         = "kafka.m7g.large"
kafka_storage_gb_per_broker = 1000

# NOTE: Override secrets via environment variables or AWS Secrets Manager:
#   export TF_VAR_db_password="..."
#   export TF_VAR_jwt_secret="..."
#   export TF_VAR_api_key="..."
#   export TF_VAR_redis_password="..."
