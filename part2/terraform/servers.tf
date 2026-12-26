variable "server_count" {
  default = 2
}

data "aws_ssm_parameter" "amazon_linux" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/phishing/app"
  retention_in_days = 30
}

resource "aws_instance" "server" {
  count = var.server_count

  ami                    = data.aws_ssm_parameter.amazon_linux.insecure_value
  instance_type          = "t3.micro"
  subnet_id              = element([aws_subnet.public_a.id, aws_subnet.public_b.id], count.index)
  vpc_security_group_ids = [aws_security_group.servers.id]
  iam_instance_profile   = aws_iam_instance_profile.server.name

  user_data_replace_on_change = true
  user_data = replace(templatefile("${path.module}/server_setup.sh", {
    bucket       = aws_s3_bucket.code.id
    code_version = md5(join("", [for file in aws_s3_object.code : file.etag]))
    db_host      = aws_db_instance.main.address
    db_secret    = aws_db_instance.main.master_user_secret[0].secret_arn
    hash_secret  = aws_secretsmanager_secret.hash_key.arn
    log_group    = aws_cloudwatch_log_group.app.name
  }), "\r\n", "\n")

  metadata_options {
    http_tokens = "required"
  }

  root_block_device {
    encrypted = true
  }

  tags = { Name = "phishing-server-${count.index + 1}" }

  lifecycle {
    ignore_changes = [ami]
  }

  depends_on = [
    aws_iam_role_policy.server,
    aws_secretsmanager_secret_version.hash_key,
    aws_route_table_association.public_a,
    aws_route_table_association.public_b
  ]
}
