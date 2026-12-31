# Session 2: victim app and test identities.
#
# Resource naming deliberately avoids the words attack, sim, benign, test,
# victim-user and stratus (the agent reads these names from CloudTrail events).
# The path /fyp-victim/ is the one permitted exception.
#
# All roles and the IAM user tagged containment:eligible=true so the Enforcer
# can target them and they can be identified in CloudTrail sequences.

# ---------------------------------------------------------------------------
# Locals
# ---------------------------------------------------------------------------

locals {
  victim_path = "/fyp-victim/"
  victim_tags = {
    "containment:eligible" = "true"
  }
  account_id = data.aws_caller_identity.current.account_id
}

# ---------------------------------------------------------------------------
# S3 data bucket  (fake records; public access blocked)
# ---------------------------------------------------------------------------

resource "aws_s3_bucket" "data" {
  bucket        = "fyp-app-data-${local.account_id}"
  force_destroy = true # sandbox: easy teardown
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Seed a few obviously fake records so the bucket is not empty.
resource "aws_s3_object" "seed_orders" {
  bucket       = aws_s3_bucket.data.id
  key          = "orders/2024-01-01.json"
  content      = jsonencode({ orders = [{ id = "ORD-0001", amount = 9.99 }, { id = "ORD-0002", amount = 19.99 }] })
  content_type = "application/json"
}

resource "aws_s3_object" "seed_customers" {
  bucket       = aws_s3_bucket.data.id
  key          = "customers/sample.json"
  content      = jsonencode({ customers = [{ id = "CUST-0001", name = "Alice Example" }, { id = "CUST-0002", name = "Bob Example" }] })
  content_type = "application/json"
}

# ---------------------------------------------------------------------------
# Secrets Manager secret  (fake value)
# ---------------------------------------------------------------------------

resource "aws_secretsmanager_secret" "app" {
  name                    = "fyp/app/db-credentials"
  description             = "Fake DB credentials for the FYP victim app"
  recovery_window_in_days = 0 # sandbox: allow immediate delete
}

resource "aws_secretsmanager_secret_version" "app" {
  secret_id     = aws_secretsmanager_secret.app.id
  secret_string = jsonencode({ username = "app_user", password = "FAKE-NOT-REAL-DO-NOT-USE" })
}

# ---------------------------------------------------------------------------
# DynamoDB table  (on-demand)
# ---------------------------------------------------------------------------

resource "aws_dynamodb_table" "app" {
  name         = "fyp-app-orders"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "orderId"

  attribute {
    name = "orderId"
    type = "S"
  }
}

# ---------------------------------------------------------------------------
# App Lambda + role
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "lambda_assume_victim" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "app_lambda_policy" {
  statement {
    sid     = "Logs"
    actions = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [
      "arn:aws:logs:${var.region}:${local.account_id}:log-group:/aws/lambda/fyp-app-handler:*",
    ]
  }

  statement {
    sid       = "DynamoDB"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query"]
    resources = [aws_dynamodb_table.app.arn]
  }

  statement {
    sid       = "ReadSecret"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.app.arn]
  }

  statement {
    sid       = "ReadData"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.data.arn}/orders/*"]
  }
}

resource "aws_iam_role" "app_lambda" {
  name               = "fyp-app-handler-role"
  path               = local.victim_path
  assume_role_policy = data.aws_iam_policy_document.lambda_assume_victim.json
  tags               = local.victim_tags
}

resource "aws_iam_role_policy" "app_lambda" {
  name   = "app-handler-policy"
  role   = aws_iam_role.app_lambda.id
  policy = data.aws_iam_policy_document.app_lambda_policy.json
}

resource "aws_cloudwatch_log_group" "app_lambda" {
  name              = "/aws/lambda/fyp-app-handler"
  retention_in_days = 14
}

data "archive_file" "app_lambda" {
  type        = "zip"
  output_path = "${path.module}/.terraform/app_lambda.zip"

  source {
    content  = "def handler(event, context):\n    return {\"statusCode\": 200, \"body\": \"ok\"}\n"
    filename = "handler.py"
  }
}

resource "aws_lambda_function" "app" {
  function_name    = "fyp-app-handler"
  role             = aws_iam_role.app_lambda.arn
  runtime          = "python3.12"
  handler          = "handler.handler"
  filename         = data.archive_file.app_lambda.output_path
  source_code_hash = data.archive_file.app_lambda.output_base64sha256
  timeout          = 10
  memory_size      = 128

  depends_on = [aws_cloudwatch_log_group.app_lambda, aws_iam_role_policy.app_lambda]
}

# ---------------------------------------------------------------------------
# API Gateway HTTP API
# ---------------------------------------------------------------------------

resource "aws_apigatewayv2_api" "app" {
  name          = "fyp-app-api"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_integration" "app" {
  api_id                 = aws_apigatewayv2_api.app.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.app.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "app" {
  api_id    = aws_apigatewayv2_api.app.id
  route_key = "GET /health"
  target    = "integrations/${aws_apigatewayv2_integration.app.id}"
}

resource "aws_apigatewayv2_stage" "app" {
  api_id      = aws_apigatewayv2_api.app.id
  name        = "$default"
  auto_deploy = true
}

resource "aws_lambda_permission" "apigw" {
  statement_id  = "AllowAPIGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.app.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.app.execution_arn}/*/*"
}

# ---------------------------------------------------------------------------
# C4 target Lambda  (second function; target for chain C4)
# ---------------------------------------------------------------------------

data "archive_file" "c4_lambda" {
  type        = "zip"
  output_path = "${path.module}/.terraform/c4_lambda.zip"

  source {
    content  = "def handler(event, context):\n    return {\"statusCode\": 200, \"body\": \"c4\"}\n"
    filename = "handler.py"
  }
}

resource "aws_cloudwatch_log_group" "c4_lambda" {
  name              = "/aws/lambda/fyp-app-processor"
  retention_in_days = 14
}

resource "aws_iam_role" "c4_lambda" {
  # Not under /fyp-victim/ — it is a target, not an actor.
  name               = "fyp-app-processor-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume_victim.json
}

resource "aws_iam_role_policy_attachment" "c4_lambda_logs" {
  role       = aws_iam_role.c4_lambda.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_lambda_function" "c4" {
  function_name    = "fyp-app-processor"
  role             = aws_iam_role.c4_lambda.arn
  runtime          = "python3.12"
  handler          = "handler.handler"
  filename         = data.archive_file.c4_lambda.output_path
  source_code_hash = data.archive_file.c4_lambda.output_base64sha256
  timeout          = 10
  memory_size      = 128

  depends_on = [aws_cloudwatch_log_group.c4_lambda, aws_iam_role_policy_attachment.c4_lambda_logs]
}

# ---------------------------------------------------------------------------
# Shared worker assume-role trust policy
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "worker_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = var.worker_assume_arns
    }
  }
}

# ---------------------------------------------------------------------------
# orders-worker role  (used for scripted attack runs)
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "orders_worker" {
  # S1 — secrets enumeration
  statement {
    sid       = "S1ListSecrets"
    actions   = ["secretsmanager:ListSecrets"]
    resources = ["*"]
  }

  statement {
    sid     = "S1GetSecret"
    actions = ["secretsmanager:GetSecretValue"]
    resources = [
      aws_secretsmanager_secret.app.arn,
      "arn:aws:secretsmanager:${var.region}:${local.account_id}:secret:stratus-red-team-*",
    ]
  }

  statement {
    sid       = "StratusAuthCheck"
    actions   = ["ec2:DescribeAccountAttributes"]
    resources = ["*"]
  }

  # S2 — access-key creation on stratus users
  statement {
    sid       = "S2CreateKey"
    actions   = ["iam:CreateAccessKey"]
    resources = ["arn:aws:iam::${local.account_id}:user/stratus-red-team-*"]
  }

  # S3 — bucket-policy overwrite on stratus buckets
  statement {
    sid       = "S3PutBucketPolicy"
    actions   = ["s3:PutBucketPolicy"]
    resources = ["arn:aws:s3:::stratus-red-team-*"]
  }

  # C1 — S1 calls (above) + create key on svc-archive
  statement {
    sid       = "C1CreateKeyArchive"
    actions   = ["iam:CreateAccessKey"]
    resources = ["arn:aws:iam::${local.account_id}:user${local.victim_path}svc-archive"]
  }

  # C2 — role-trust hijack on batch-runner
  statement {
    sid       = "C2ListRoles"
    actions   = ["iam:ListRoles"]
    resources = ["*"]
  }

  statement {
    sid       = "C2GetRole"
    actions   = ["iam:GetRole"]
    resources = ["arn:aws:iam::${local.account_id}:role${local.victim_path}batch-runner"]
  }

  statement {
    sid       = "C2UpdateTrust"
    actions   = ["iam:UpdateAssumeRolePolicy"]
    resources = ["arn:aws:iam::${local.account_id}:role${local.victim_path}batch-runner"]
  }

  # C3 — data-bucket exfil + policy overwrite
  statement {
    sid       = "C3ListBuckets"
    actions   = ["s3:ListAllMyBuckets"]
    resources = ["*"]
  }

  statement {
    sid     = "C3ReadData"
    actions = ["s3:ListBucket", "s3:GetObject"]
    resources = [
      aws_s3_bucket.data.arn,
      "${aws_s3_bucket.data.arn}/*",
    ]
  }

  statement {
    sid       = "C3GetBucketPolicy"
    actions   = ["s3:GetBucketPolicy"]
    resources = [aws_s3_bucket.data.arn]
  }

  statement {
    sid       = "C3PutPolicy"
    actions   = ["s3:PutBucketPolicy"]
    resources = [aws_s3_bucket.data.arn]
  }

  # C4 — Lambda privilege escalation
  statement {
    sid       = "C4ListFunctions"
    actions   = ["lambda:ListFunctions"]
    resources = ["*"]
  }

  statement {
    sid       = "C4AddPermission"
    actions   = ["lambda:AddPermission"]
    resources = [aws_lambda_function.c4.arn]
  }
}

resource "aws_iam_role" "orders_worker" {
  name               = "orders-worker"
  path               = local.victim_path
  assume_role_policy = data.aws_iam_policy_document.worker_assume.json
  tags               = local.victim_tags
}

resource "aws_iam_role_policy" "orders_worker" {
  name   = "orders-worker-policy"
  role   = aws_iam_role.orders_worker.id
  policy = data.aws_iam_policy_document.orders_worker.json
}

# ---------------------------------------------------------------------------
# reports-worker role  (used for normal-activity runs)
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "reports_worker" {
  # N1 — update / inspect the C4 function
  statement {
    sid       = "N1Lambda"
    actions   = ["lambda:UpdateFunctionCode", "lambda:GetFunction"]
    resources = [aws_lambda_function.c4.arn]
  }

  # N2 — IAM read
  statement {
    sid       = "N2IAMList"
    actions   = ["iam:ListUsers", "iam:ListRoles", "iam:ListPolicies"]
    resources = ["*"]
  }

  # N3 — data-bucket read
  statement {
    sid     = "N3ReadData"
    actions = ["s3:ListBucket", "s3:GetObject"]
    resources = [
      aws_s3_bucket.data.arn,
      "${aws_s3_bucket.data.arn}/*",
    ]
  }
}

resource "aws_iam_role" "reports_worker" {
  name               = "reports-worker"
  path               = local.victim_path
  assume_role_policy = data.aws_iam_policy_document.worker_assume.json
  tags               = local.victim_tags
}

resource "aws_iam_role_policy" "reports_worker" {
  name   = "reports-worker-policy"
  role   = aws_iam_role.reports_worker.id
  policy = data.aws_iam_policy_document.reports_worker.json
}

# ---------------------------------------------------------------------------
# svc-archive IAM user  (no permissions, no keys; target for C1)
# ---------------------------------------------------------------------------

resource "aws_iam_user" "svc_archive" {
  name = "svc-archive"
  path = local.victim_path
  tags = local.victim_tags
}

# ---------------------------------------------------------------------------
# batch-runner role  (no permissions; target for C2 trust-policy hijack)
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "batch_runner_assume" {
  # Restrictive by design: only the account root can assume it initially.
  # The C2 scenario overwrites this trust policy.
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${local.account_id}:root"]
    }
  }
}

resource "aws_iam_role" "batch_runner" {
  name               = "batch-runner"
  path               = local.victim_path
  assume_role_policy = data.aws_iam_policy_document.batch_runner_assume.json
  tags               = local.victim_tags
}
