locals {
  prefix = "app-${var.environment}"
}

resource "google_compute_network" "isolated" {
  project                 = var.project_id
  name                    = "${local.prefix}-vpc"
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"
}

resource "google_compute_subnetwork" "private" {
  project                  = var.project_id
  name                     = "${local.prefix}-private-subnet"
  region                   = var.region
  network                  = google_compute_network.isolated.id
  ip_cidr_range            = var.subnet_cidr
  private_ip_google_access = true

  log_config {
    aggregation_interval = "INTERVAL_1_MIN"
    flow_sampling        = 0.5
    metadata             = "INCLUDE_ALL_METADATA"
  }
}

# Controlled outbound NAT for private workloads (zero direct public VM IPs)
resource "google_compute_router" "nat" {
  project = var.project_id
  name    = "${local.prefix}-router"
  region  = var.region
  network = google_compute_network.isolated.id
}

resource "google_compute_router_nat" "private" {
  project                            = var.project_id
  name                               = "${local.prefix}-nat"
  router                             = google_compute_router.nat.name
  region                             = var.region
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "LIST_OF_SUBNETWORKS"

  subnetwork {
    name                    = google_compute_subnetwork.private.id
    source_ip_ranges_to_nat = ["ALL_IP_RANGES"]
  }

  log_config {
    enable = true
    filter = "ERRORS_ONLY"
  }
}

# Least-privilege workload SA (zero Owner/Editor, zero Compute/IAM Admin, zero TokenCreator)
resource "google_service_account" "workload" {
  project      = var.project_id
  account_id   = "${local.prefix}-runtime-sa"
  display_name = "Isolated Workload Runtime SA (${var.environment})"
}

resource "google_project_iam_member" "runtime_observability" {
  for_each = toset([
    "roles/logging.logWriter",
    "roles/monitoring.metricWriter",
    "roles/artifactregistry.reader",
  ])
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.workload.email}"
}

# Firewall: default-deny ingress/egress, IAP SSH only, Private Google Access
resource "google_compute_firewall" "deny_all_ingress" {
  project       = var.project_id
  name          = "${local.prefix}-deny-ingress"
  network       = google_compute_network.isolated.id
  direction     = "INGRESS"
  priority      = 65000
  source_ranges = ["0.0.0.0/0"]

  deny {
    protocol = "all"
  }
}

resource "google_compute_firewall" "deny_all_egress" {
  project            = var.project_id
  name               = "${local.prefix}-deny-egress"
  network            = google_compute_network.isolated.id
  direction          = "EGRESS"
  priority           = 65000
  destination_ranges = ["0.0.0.0/0"]

  deny {
    protocol = "all"
  }
}

resource "google_compute_firewall" "iap_ssh_only" {
  project                 = var.project_id
  name                    = "${local.prefix}-allow-iap-ssh"
  network                 = google_compute_network.isolated.id
  direction               = "INGRESS"
  priority                = 1000
  source_ranges           = ["35.235.240.0/20"]
  target_service_accounts = [google_service_account.workload.email]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_firewall" "allow_pga_egress" {
  project            = var.project_id
  name               = "${local.prefix}-allow-pga-egress"
  network            = google_compute_network.isolated.id
  direction          = "EGRESS"
  priority           = 1000
  destination_ranges = ["199.36.153.4/30", "199.36.153.8/30"]

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

resource "google_compute_firewall" "allow_approved_egress" {
  count              = length(var.egress_allowed_cidrs) > 0 ? 1 : 0
  project            = var.project_id
  name               = "${local.prefix}-allow-approved-egress"
  network            = google_compute_network.isolated.id
  direction          = "EGRESS"
  priority           = 1100
  destination_ranges = var.egress_allowed_cidrs

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

# Private Shielded VM (no public IP, 2FA OS Login, block project SSH keys)
resource "google_compute_instance" "private_app" {
  project                   = var.project_id
  name                      = "${local.prefix}-vm"
  zone                      = var.zone
  machine_type              = "e2-medium"
  allow_stopping_for_update = true
  can_ip_forward            = false
  deletion_protection       = var.environment == "prod"

  boot_disk {
    initialize_params {
      image = "projects/ubuntu-os-cloud/global/images/family/ubuntu-2404-lts-amd64"
      size  = 20
      type  = "pd-balanced"
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.private.id
    # Intentionally omit access_config so instance receives Private IP only
  }

  metadata = {
    enable-oslogin         = "TRUE"
    enable-oslogin-2fa     = "TRUE"
    block-project-ssh-keys = "TRUE"
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  service_account {
    email  = google_service_account.workload.email
    scopes = ["https://www.googleapis.com/auth/cloud-platform"]
  }
}

# Enforced private storage bucket + append-only backup role
resource "google_storage_bucket" "backups" {
  project                     = var.project_id
  name                        = "${var.project_id}-${local.prefix}-backups"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  versioning {
    enabled = true
  }
}

resource "google_storage_bucket_iam_member" "backup_writer" {
  bucket = google_storage_bucket.backups.name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.workload.email}"
}

# Secret Manager container only (populate version payload outside Terraform)
resource "google_secret_manager_secret" "app_jwt_secret" {
  project   = var.project_id
  secret_id = "${local.prefix}-jwt-signing-secret"

  replication {
    auto {}
  }
}

resource "google_secret_manager_secret_iam_member" "workload_secret_reader" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.app_jwt_secret.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.workload.email}"
}

# Workload Identity Federation (GitHub OIDC restricted to main/tags of single repo)
resource "google_iam_workload_identity_pool" "github" {
  project                   = var.project_id
  workload_identity_pool_id = "${local.prefix}-github-wif"
  display_name              = "GitHub Actions OIDC (${var.environment})"
}

resource "google_iam_workload_identity_pool_provider" "github" {
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-oidc"
  display_name                       = "GitHub Protected Branch/Tag OIDC"

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }

  attribute_mapping = {
    "google.subject"       = "assertion.sub"
    "attribute.repository" = "assertion.repository"
    "attribute.ref"        = "assertion.ref"
  }

  attribute_condition = "assertion.repository == \"${var.allowed_github_repo}\" && (assertion.ref == \"refs/heads/main\" || startsWith(assertion.ref, \"refs/tags/\"))"
}

# Data Access audit logs for token & secret activity
resource "google_project_iam_audit_config" "iamcredentials" {
  project = var.project_id
  service = "iamcredentials.googleapis.com"
  audit_log_config { log_type = "ADMIN_READ" }
  audit_log_config { log_type = "DATA_READ" }
  audit_log_config { log_type = "DATA_WRITE" }
}

resource "google_project_iam_audit_config" "secretmanager" {
  project = var.project_id
  service = "secretmanager.googleapis.com"
  audit_log_config { log_type = "ADMIN_READ" }
  audit_log_config { log_type = "DATA_READ" }
  audit_log_config { log_type = "DATA_WRITE" }
}

# Optional Budget Alert (triggers notifications; does not impose automatic hard spend shutoff)
resource "google_billing_budget" "monthly_alert" {
  count           = var.billing_account_id != "" ? 1 : 0
  billing_account = var.billing_account_id
  display_name    = "${local.prefix}-monthly-alert"

  budget_filter {
    projects = ["projects/${var.project_id}"]
  }

  amount {
    specified_amount {
      currency_code = "USD"
      units         = var.monthly_budget_amount
    }
  }

  threshold_rules { threshold_percent = 0.5 }
  threshold_rules { threshold_percent = 0.9 }
  threshold_rules { threshold_percent = 1.0 }
}
