resource "random_password" "hash_key" {
  length  = 64
  special = false
}

resource "aws_secretsmanager_secret" "hash_key" {
  name                    = "phishing-hash-key"
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "hash_key" {
  secret_id     = aws_secretsmanager_secret.hash_key.id
  secret_string = random_password.hash_key.result
}

resource "aws_iam_role" "server" {
  name = "phishing-server"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "server" {
  name = "read-code-and-secrets"
  role = aws_iam_role.server.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = "secretsmanager:GetSecretValue"
        Resource = [
          aws_db_instance.main.master_user_secret[0].secret_arn,
          aws_secretsmanager_secret.hash_key.arn
        ]
      },
      {
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = aws_s3_bucket.code.arn
      },
      {
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "${aws_s3_bucket.code.arn}/*"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "remote_access" {
  role       = aws_iam_role.server.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy_attachment" "monitoring" {
  role       = aws_iam_role.server.name
  policy_arn = "arn:aws:iam::aws:policy/CloudWatchAgentServerPolicy"
}

resource "aws_iam_instance_profile" "server" {
  name = "phishing-server"
  role = aws_iam_role.server.name
}
