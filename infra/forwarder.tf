# S1-3: Forwarder Lambda. Logs one JSON line per event (used for latency, S1-5)
# and, if webhook_url is set, POSTs the event to the FastAPI webhook.

data "archive_file" "forwarder" {
  type        = "zip"
  source_file = "${path.module}/forwarder/handler.py"
  output_path = "${path.module}/.terraform/forwarder.zip"
}

resource "aws_cloudwatch_log_group" "forwarder" {
  name              = "/aws/lambda/fyp-forwarder"
  retention_in_days = 14
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# Deliberately NOT tagged containment:eligible, so the Enforcer can never touch it.
resource "aws_iam_role" "forwarder" {
  name               = "fyp-forwarder-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "forwarder_logs" {
  statement {
    sid       = "WriteLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.forwarder.arn}:*"]
  }

  statement {
    sid     = "ReadHmacSecret"
    actions = ["ssm:GetParameter"]
    # Least privilege: only the one parameter this Lambda needs.
    resources = [
      "arn:aws:ssm:${var.region}:${data.aws_caller_identity.current.account_id}:parameter${var.hmac_ssm_param}"
    ]
  }
}

resource "aws_iam_role_policy" "forwarder_logs" {
  name   = "write-own-logs"
  role   = aws_iam_role.forwarder.id
  policy = data.aws_iam_policy_document.forwarder_logs.json
}

resource "aws_lambda_function" "forwarder" {
  function_name    = "fyp-forwarder"
  role             = aws_iam_role.forwarder.arn
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.forwarder.output_path
  source_code_hash = data.archive_file.forwarder.output_base64sha256
  timeout          = 10
  memory_size      = 128

  environment {
    variables = {
      WEBHOOK_URL            = var.webhook_url
      HMAC_PARAM             = var.hmac_ssm_param
      IGNORED_PRINCIPAL_ARNS = jsonencode(var.ignored_principal_arns)
      LOG_LEVEL              = "INFO"
    }
  }

  depends_on = [aws_cloudwatch_log_group.forwarder, aws_iam_role_policy.forwarder_logs]
}

resource "aws_lambda_function_event_invoke_config" "forwarder" {
  function_name          = aws_lambda_function.forwarder.function_name
  maximum_retry_attempts = 2
}
