variable "project_id" {
  description = "Synthetic or isolated non-production GCP project ID."
  type        = string
}

variable "environment" {
  description = "Logical environment separation identifier (dev or prod)."
  type        = string
  validation {
    condition     = contains(["dev", "prod"], var.environment)
    error_message = "environment must be dev or prod."
  }
}

variable "region" {
  type    = string
  default = "us-central1"
}

variable "zone" {
  type    = string
  default = "us-central1-a"
}

variable "subnet_cidr" {
  type    = string
  default = "10.80.1.0/24"
}

variable "allowed_github_repo" {
  type    = string
  default = "example-org/example-app"
}

variable "billing_account_id" {
  description = "Optional Billing Account ID; empty disables budget creation in template defaults."
  type        = string
  default     = ""
}

variable "monthly_budget_amount" {
  type    = string
  default = "100"
}

variable "egress_allowed_cidrs" {
  description = "Explicitly approved HTTPS egress destinations alongside Private Google Access."
  type        = list(string)
  default     = []
}
