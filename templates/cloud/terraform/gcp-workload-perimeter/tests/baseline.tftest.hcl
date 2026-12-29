mock_provider "google" {}

run "verify_dev_perimeter_guardrails" {
  command = plan

  variables {
    project_id          = "synthetic-dev-0001"
    environment         = "dev"
    allowed_github_repo = "example-org/example-app"
  }

  assert {
    condition     = google_storage_bucket.backups.public_access_prevention == "enforced"
    error_message = "Backup bucket must enforce public_access_prevention."
  }

  assert {
    condition     = google_storage_bucket.backups.uniform_bucket_level_access == true
    error_message = "Backup bucket must enforce uniform_bucket_level_access."
  }

  assert {
    condition     = length(google_compute_instance.private_app.network_interface[0].access_config) == 0
    error_message = "Private VM must not attach a public access_config."
  }

  assert {
    condition     = google_compute_instance.private_app.metadata["enable-oslogin-2fa"] == "TRUE"
    error_message = "OS Login 2FA must remain enabled."
  }

  assert {
    condition     = google_storage_bucket_iam_member.backup_writer.role == "roles/storage.objectCreator"
    error_message = "Runtime SA must only receive append-only objectCreator on backups."
  }
}
