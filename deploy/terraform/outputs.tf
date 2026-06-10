# SENTINEL Platform — Terraform Outputs

output "cluster_info" {
  description = "EKS cluster connection information"
  value = {
    endpoint        = module.eks.cluster_endpoint
    name            = module.eks.cluster_name
    security_group  = module.eks.cluster_security_group_id
    oidc_issuer_url = module.eks.cluster_oidc_issuer_url
  }
}

output "database" {
  description = "PostgreSQL database connection details"
  value = {
    endpoint = aws_db_instance.postgres.endpoint
    port     = aws_db_instance.postgres.port
    database = aws_db_instance.postgres.db_name
    username = aws_db_instance.postgres.username
    # Password available in AWS Secrets Manager
  }
  sensitive = true
}

output "cache" {
  description = "Redis cache endpoint"
  value = {
    endpoint = aws_elasticache_cluster.redis.cache_nodes[0].address
    port     = aws_elasticache_cluster.redis.cache_nodes[0].port
  }
}

output "messaging" {
  description = "Kafka message bus endpoints"
  value = {
    bootstrap_brokers           = aws_msk_cluster.kafka.bootstrap_brokers
    bootstrap_brokers_tls       = aws_msk_cluster.kafka.bootstrap_brokers_tls
    zookeeper_connect_string    = aws_msk_cluster.kafka.zookeeper_connect_string
  }
  sensitive = true
}

output "storage" {
  description = "S3 bucket for PCAP evidence storage"
  value = {
    bucket_name = aws_s3_bucket.sentinel.id
    bucket_arn  = aws_s3_bucket.sentinel.arn
  }
}

output "kubeconfig" {
  description = "Kubernetes kubeconfig command"
  value       = "aws eks update-kubeconfig --region ${var.aws_region} --name ${module.eks.cluster_name}"
}

output "helm_values" {
  description = "Configuration values for Helm deployment"
  value = {
    postgres_host = aws_db_instance.postgres.endpoint
    redis_host    = aws_elasticache_cluster.redis.cache_nodes[0].address
    kafka_brokers = aws_msk_cluster.kafka.bootstrap_brokers
    s3_bucket     = aws_s3_bucket.sentinel.id
    region        = var.aws_region
  }
  sensitive = true
}
