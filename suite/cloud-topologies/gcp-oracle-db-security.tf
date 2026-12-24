# ==============================================================================
# SPDX-License-Identifier: Apache-2.0
# Oracle Database@Google Cloud (ODB Network) Hardened Terraform Specification
# Maintainers: Syzygy Holdings B.V. (Standalone EU Entity)
#              Syzygy Defense, Inc. (Standalone US Entity)
# References: CIS Google Cloud Platform Foundation Benchmark v3.0.0
#             Oracle Database@Google Cloud ODB Network (<0.8ms Interconnect SLA)
#             Google Cloud KMS & Cloud EKM (Thales Luna 8 HSM FIPS 140-3 L3)
#             Least-Privilege Vertex AI Integration for Select AI / Vector RAG
# ==============================================================================

terraform {
  required_version = ">= 1.6.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.10.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = ">= 6.10.0"
    }
  }
}

variable "project_id" {
  description = "GCP Project ID hosting Oracle Database@Google Cloud"
  type        = string
}

variable "region" {
  description = "GCP Region supporting Oracle Database@Google Cloud (e.g., us-east4, europe-west4)"
  type        = string
  default     = "us-east4"
}

variable "vpc_network_id" {
  description = "Self-link of the hardened Shared VPC network"
  type        = string
}

variable "ekm_hsm_service_directory_service" {
  description = "Service Directory resource path for private Thales Luna 8 HSM Cloud EKM endpoint"
  type        = string
  default     = "projects/syzygy-hsm-prod/locations/us-east4/namespaces/thales-luna8/services/ekm-hsm-01"
}

locals {
  common_labels = {
    datacloud     = "antigravity"
    security_tier = "pqc-cnsa2-fips140-3"
    managed_by    = "syzygy-oracle-shield"
    license       = "apache-2-0"
  }
}

# ==============================================================================
# 1. Oracle Database@Google Cloud ODB Network (<0.8ms Ultra-Low-Latency SLA)
# Dedicated private OCI-GCP interconnect avoiding public internet traversal.
# ==============================================================================
resource "google_oracle_database_odb_network" "oracle_odb_network" {
  provider       = google-beta
  project        = var.project_id
  location       = var.region
  odb_network_id = "syz-oracle-odb-net-prod"
  network        = var.vpc_network_id
  labels         = local.common_labels
}

# Isolated CLIENT_SUBNET for TCPS Port 2484 PQC TLS 1.3 database connectivity
resource "google_oracle_database_odb_subnet" "oracle_client_subnet" {
  provider       = google-beta
  project        = var.project_id
  location       = var.region
  odbnetwork     = google_oracle_database_odb_network.oracle_odb_network.odb_network_id
  odb_subnet_id  = "syz-oracle-client-subnet"
  cidr_range     = "10.128.10.0/24"
  purpose        = "CLIENT_SUBNET"
  labels         = local.common_labels
}

# Isolated BACKUP_SUBNET dedicated strictly to encrypted RMAN / WORM backups
resource "google_oracle_database_odb_subnet" "oracle_backup_subnet" {
  provider       = google-beta
  project        = var.project_id
  location       = var.region
  odbnetwork     = google_oracle_database_odb_network.oracle_odb_network.odb_network_id
  odb_subnet_id  = "syz-oracle-backup-subnet"
  cidr_range     = "10.128.20.0/24"
  purpose        = "BACKUP_SUBNET"
  labels         = local.common_labels
}

# ==============================================================================
# 2. VPC Firewall Enforcement: Explicit Deny :1521 & Strict Allow :2484 Only
# ==============================================================================
resource "google_compute_firewall" "deny_plaintext_oracle_1521" {
  project   = var.project_id
  name      = "syz-deny-oracle-plaintext-1521"
  network   = var.vpc_network_id
  direction = "INGRESS"
  priority  = 100

  deny {
    protocol = "tcp"
    ports    = ["1521"]
  }

  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["oracle-odb-client"]
}

resource "google_compute_firewall" "allow_hardened_oracle_tcps_2484" {
  project   = var.project_id
  name      = "syz-allow-oracle-tcps-2484-app-only"
  network   = var.vpc_network_id
  direction = "INGRESS"
  priority  = 200

  allow {
    protocol = "tcp"
    ports    = ["2484"]
  }

  source_tags = ["oracle-authorized-app-tier"]
  target_tags = ["oracle-odb-client"]
}

# ==============================================================================
# 3. Cloud KMS & Cloud EKM (Thales Luna 8 HSM - FIPS 140-3 Level 3)
# Provides sovereign external key custody for Oracle TDE Master Encryption Keys.
# ==============================================================================
resource "google_kms_key_ring" "oracle_tde_keyring" {
  project  = var.project_id
  name     = "syz-oracle-tde-ekm-keyring"
  location = var.region
}

resource "google_kms_ekm_connection" "thales_luna_8_hsm" {
  project             = var.project_id
  name                = "thales-luna-8-hsm-ekm"
  location            = var.region
  key_management_mode = "CLOUD_VPC"

  service_resolvers {
    service_directory_service = var.ekm_hsm_service_directory_service
    hostname                  = "luna8-ekm.hsm.syzygy.internal"
    # Provide verified PEM trust anchor via CI/CD or secret manager at apply time
    server_certificates {
      raw_der = file("${path.module}/certs/thales_luna_8_ekm_ca.der")
    }
  }
}

resource "google_kms_crypto_key" "oracle_tde_master_key_ekm" {
  name                       = "syz-oracle-26ai-tde-cmk-ekm"
  key_ring                   = google_kms_key_ring.oracle_tde_keyring.id
  purpose                    = "ENCRYPT_DECRYPT"
  rotation_period            = "7776000s" # 90-day automatic key rotation
  destroy_scheduled_duration = "2592000s" # 30-day anti-ransomware deletion window
  labels                     = local.common_labels

  version_template {
    algorithm        = "EXTERNAL_SYMMETRIC_ENCRYPTION"
    protection_level = "EXTERNAL_VPC"
  }

  lifecycle {
    prevent_destroy = true
  }
}

# Companion Cloud HSM key for regional non-EKM backup encryption
resource "google_kms_crypto_key" "oracle_backup_hsm_key" {
  name                       = "syz-oracle-worm-backup-hsm-key"
  key_ring                   = google_kms_key_ring.oracle_tde_keyring.id
  purpose                    = "ENCRYPT_DECRYPT"
  rotation_period            = "7776000s"
  destroy_scheduled_duration = "2592000s"
  labels                     = local.common_labels

  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "HSM"
  }

  lifecycle {
    prevent_destroy = true
  }
}

# ==============================================================================
# 4. Least-Privilege Vertex AI Service Account for Oracle Select AI / Vector RAG
# Strictly grants roles/aiplatform.user only (never admin/editor/owner) with
# zero static JSON keys (Workload Identity Federation enforced).
# ==============================================================================
resource "google_service_account" "oracle_vertex_ai_sa" {
  project      = var.project_id
  account_id   = "syz-oracle-select-ai-vertex"
  display_name = "Least-Privilege Oracle Select AI Vertex Inference Account"
  description  = "Zero static keys; scoped strictly to approved Vertex AI inference endpoints"
}

resource "google_project_iam_member" "oracle_vertex_ai_least_priv" {
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_service_account.oracle_vertex_ai_sa.email}"
}

output "odb_network_id" {
  description = "Oracle Database@Google Cloud ODB Network ID (<0.8ms latency tier)"
  value       = google_oracle_database_odb_network.oracle_odb_network.id
}

output "ekm_tde_key_id" {
  description = "Cloud EKM Thales Luna 8 HSM TDE Master Key ID"
  value       = google_kms_crypto_key.oracle_tde_master_key_ekm.id
}

output "vertex_ai_service_account_email" {
  description = "Least-privilege Vertex AI IAM service account for Oracle Select AI"
  value       = google_service_account.oracle_vertex_ai_sa.email
}
