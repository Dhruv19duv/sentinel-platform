# SENTINEL Platform — Terraform Variables

variable "aws_region" {
  description = "AWS region for deployment"
  type        = string
  default     = "ap-south-1"  # Mumbai — optimal for India compliance
}

variable "environment" {
  description = "Deployment environment (dev, staging, production)"
  type        = string
  validation {
    condition     = contains(["dev", "staging", "production", "drdo", "government"], var.environment)
    error_message = "Environment must be one of: dev, staging, production, drdo, government"
  }
}

variable "vpc_cidr" {
  description = "VPC CIDR range"
  type        = string
  default     = "10.0.0.0/16"
}

variable "availability_zones" {
  description = "AWS availability zones"
  type        = list(string)
  default     = ["ap-south-1a", "ap-south-1b", "ap-south-1c"]
}

variable "private_subnet_cidrs" {
  description = "Private subnet CIDR ranges"
  type        = list(string)
  default     = ["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"]
}

variable "public_subnet_cidrs" {
  description = "Public subnet CIDR ranges"
  type        = list(string)
  default     = ["10.0.101.0/24", "10.0.102.0/24", "10.0.103.0/24"]
}

# EKS
variable "eks_node_desired_size" {
  description = "Desired number of EKS worker nodes"
  type        = number
  default     = 3
}

variable "eks_node_min_size" {
  description = "Minimum number of EKS worker nodes"
  type        = number
  default     = 3
}

variable "eks_node_max_size" {
  description = "Maximum number of EKS worker nodes"
  type        = number
  default     = 10
}

variable "eks_instance_types" {
  description = "EKS worker node instance types"
  type        = list(string)
  default     = ["m6i.2xlarge", "m6i.xlarge"]
}

# RDS PostgreSQL
variable "postgres_instance_class" {
  description = "RDS PostgreSQL instance class"
  type        = string
  default     = "db.r6g.large"
}

variable "postgres_storage_gb" {
  description = "RDS PostgreSQL storage size (GB)"
  type        = number
  default     = 500
}

variable "postgres_max_storage_gb" {
  description = "RDS PostgreSQL max storage for autoscaling (GB)"
  type        = number
  default     = 2000
}

# ElastiCache Redis
variable "redis_node_type" {
  description = "ElastiCache Redis node type"
  type        = string
  default     = "cache.r6g.large"
}

variable "redis_node_count" {
  description = "Number of Redis cache nodes"
  type        = number
  default     = 2
}

# MSK Kafka
variable "kafka_broker_count" {
  description = "Number of MSK Kafka brokers"
  type        = number
  default     = 3
}

variable "kafka_instance_type" {
  description = "MSK Kafka broker instance type"
  type        = string
  default     = "kafka.m7g.large"
}

variable "kafka_storage_gb_per_broker" {
  description = "Kafka storage per broker (GB)"
  type        = number
  default     = 500
}
