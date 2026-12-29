output "vpc_name" {
  value = google_compute_network.isolated.name
}

output "workload_service_account" {
  value = google_service_account.workload.email
}

output "backup_bucket" {
  value = google_storage_bucket.backups.name
}

output "wif_provider_name" {
  value = google_iam_workload_identity_pool_provider.github.name
}
