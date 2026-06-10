# SENTINEL Platform — Development Environment
# Minimal, cost-effective infrastructure for dev/testing
# ──────────────────────────────────────────────────────────

environment = "dev"

aws_region = "ap-south-1"

# VPC — smallest footprint
vpc_cidr              = "10.0.0.0/16"
availability_zones    = ["ap-south-1a", "ap-south-1b"]
private_subnet_cidrs  = ["10.0.1.0/24", "10.0.2.0/24"]
public_subnet_cidrs   = ["10.0.101.0/24", "10.0.102.0/24"]

# EKS — minimal nodes
eks_node_desired_size = 2
eks_node_min_size     = 1
eks_node_max_size     = 3
eks_instance_types    = ["t3.xlarge"]  # Cheapest + burstable

# RDS PostgreSQL — smallest available
postgres_instance_class = "db.t3.medium"
postgres_storage_gb     = 100
postgres_max_storage_gb = 500

# ElastiCache Redis — single node
redis_node_type  = "cache.t3.medium"
redis_node_count = 1

# MSK Kafka — minimal brokers
kafka_broker_count          = 2
kafka_instance_type         = "kafka.t3.small"
kafka_storage_gb_per_broker = 100
