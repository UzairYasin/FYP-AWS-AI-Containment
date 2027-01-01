output "event_rule_name" {
  value = aws_cloudwatch_event_rule.suspicious_api.name
}

output "debug_log_group" {
  value = aws_cloudwatch_log_group.events_debug.name
}

output "forwarder_log_group" {
  value = aws_cloudwatch_log_group.forwarder.name
}

output "events_bucket" {
  value = aws_s3_bucket.events.id
}

output "orders_worker_role_arn" {
  value       = aws_iam_role.orders_worker.arn
  description = "ARN of the orders-worker role (attack runs)"
}

output "reports_worker_role_arn" {
  value       = aws_iam_role.reports_worker.arn
  description = "ARN of the reports-worker role (normal-activity runs)"
}

output "data_bucket" {
  value       = aws_s3_bucket.data.id
  description = "Name of the app data bucket (fake records)"
}
