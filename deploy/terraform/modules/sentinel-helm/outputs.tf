# SENTINEL Helm Module — Outputs

output "release_name" {
  description = "Name of the Helm release"
  value       = helm_release.sentinel.name
}

output "release_namespace" {
  description = "Namespace where SENTINEL is deployed"
  value       = helm_release.sentinel.namespace
}

output "release_status" {
  description = "Status of the Helm release"
  value       = helm_release.sentinel.status
}

output "release_version" {
  description = "Version of the deployed Helm chart"
  value       = helm_release.sentinel.version
}

output "cert_manager_status" {
  description = "Status of cert-manager installation"
  value       = var.enable_cert_manager ? helm_release.cert_manager[0].status : "disabled"
}
