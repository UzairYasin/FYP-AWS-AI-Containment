# S1-2: CloudTrail management events arrive on the default EventBridge bus as
# "AWS API Call via CloudTrail". This rule is the pre-filter.

# Debug target: lets us see exactly what the rule matched. Name MUST start with /aws/events/.
resource "aws_cloudwatch_log_group" "events_debug" {
  name              = "/aws/events/fyp-debug"
  retention_in_days = 7
}

data "aws_iam_policy_document" "events_to_logs" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.events_debug.arn}:*"]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com", "delivery.logs.amazonaws.com"]
    }
  }
}

resource "aws_cloudwatch_log_resource_policy" "events" {
  policy_name     = "fyp-events-to-logs"
  policy_document = data.aws_iam_policy_document.events_to_logs.json
}

resource "aws_cloudwatch_event_rule" "suspicious_api" {
  name        = "fyp-suspicious-api-calls"
  description = "Pre-filter: security-relevant management events from non-service callers"
  state       = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"

  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    source        = ["aws.iam", "aws.sts", "aws.s3", "aws.lambda", "aws.secretsmanager"]
    detail = {
      # No eventName filter: the agent needs whole sequences to reason about.
      # Skip AWS-service callers so our own Lambda cannot trigger a feedback loop.
      userIdentity = {
        type = [{ "anything-but" = ["AWSService"] }]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "debug" {
  rule      = aws_cloudwatch_event_rule.suspicious_api.name
  target_id = "debug-log-group"
  arn       = aws_cloudwatch_log_group.events_debug.arn
}

resource "aws_cloudwatch_event_target" "forwarder" {
  rule      = aws_cloudwatch_event_rule.suspicious_api.name
  target_id = "forwarder-lambda"
  arn       = aws_lambda_function.forwarder.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.forwarder.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.suspicious_api.arn
}
