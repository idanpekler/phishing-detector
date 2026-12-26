locals {
  code_folder = "${path.module}/.."

  code_files = setunion(
    fileset(local.code_folder, "*.py"),
    fileset(local.code_folder, "templates/*"),
    ["requirements.txt", "schema.sql"]
  )
}

resource "aws_s3_bucket" "code" {
  bucket_prefix = "phishing-code-"
  force_destroy = true
}

resource "aws_s3_object" "code" {
  for_each = local.code_files

  bucket = aws_s3_bucket.code.id
  key    = each.value
  source = "${local.code_folder}/${each.value}"
  etag   = filemd5("${local.code_folder}/${each.value}")
}
