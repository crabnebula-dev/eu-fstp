# The two backup buckets (ADR-012). OpenTofu owns the buckets and their
# settings only, never an object in them. The hosts write with their own
# keys, kept under /etc/fstp and never here.
#
# Not managed yet, on purpose:
#   - the object lock mode and default retention of the cold bucket. They
#     stay open until ADR-005 verify items V14 and V19 are answered, and a
#     wrong compliance-mode retention cannot be undone;
#   - lifecycle rules. fstp-backup prunes itself (keep 35 days, at least
#     5 base backups) and the <cluster>/witness/ prefix must never expire.
#   - expiry of noncurrent versions in the hot bucket. With versioning on,
#     pruned backups leave old versions behind until such a rule exists.

resource "minio_s3_bucket" "backup" {
  bucket = var.backup_bucket

  lifecycle {
    prevent_destroy = true
    ignore_changes  = [acl]
  }
}

resource "minio_s3_bucket_versioning" "backup" {
  bucket = minio_s3_bucket.backup.bucket

  versioning_configuration {
    status = "Enabled"
  }
}

resource "minio_s3_bucket" "backup_cold" {
  bucket         = var.backup_cold_bucket
  object_locking = true

  lifecycle {
    prevent_destroy = true
    ignore_changes  = [acl]
  }
}

resource "minio_s3_bucket_versioning" "backup_cold" {
  bucket = minio_s3_bucket.backup_cold.bucket

  versioning_configuration {
    status = "Enabled"
  }
}
