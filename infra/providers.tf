# Token from HCLOUD_TOKEN. A read-only token is enough for plan.
provider "hcloud" {}

# Hetzner Object Storage through its S3 API, as Hetzner documents.
provider "minio" {
  minio_server = var.s3_endpoint
  minio_region = var.s3_region
  minio_ssl    = true
}
