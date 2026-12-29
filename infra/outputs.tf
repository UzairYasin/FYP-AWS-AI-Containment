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
