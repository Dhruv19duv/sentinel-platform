# SENTINEL Platform — Staging Environment
# Production-like for pre-release validation
# ──────────────────────────────────────────────────────────

environment = "staging"

aws_region = "ap-south-1"

# VPC — HA with 3 AZs
vpc_cidr              = "10.0.0.0/16"
availability_zones    = ["ap-south-1a", "ap-south-1b", "ap-south-1c"]
private_subnet_cidrs  = ["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"]
public_subnet_cidrs   = ["10.0.101.0/24", "10.0.102.0/24", "10.0.103.0/24"]

# EKS — standard nodes
eks_node_desired_size = 3
eks_node_min_size     = 2
eks_node_max_size     = 6
eks_instance_types    = ["m6i.xlarge", "m6i.large"]

# RDS PostgreSQL — HA ready
postgres_instance_class = "db.r6g.large"
postgres_storage_gb     = 300
postgres_max_storage_gb = 1000

# ElastiCache Redis — cluster mode
redis_node_type  = "cache.r6g.large"
redis_node_count = 2

# MSK Kafka — 3 brokers
kafka_broker_count          = 3
kafka_instance_type         = "kafka.m7g.large"
kafka_storage_gb_per_broker = 300
