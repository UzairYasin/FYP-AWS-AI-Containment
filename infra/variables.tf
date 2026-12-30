variable "region" {
  type        = string
  description = "Single sandbox region. us-east-1 receives global IAM events."
  default     = "us-east-1"
}

variable "aws_profile" {
  type        = string
  description = "Named AWS CLI profile that points at the SANDBOX account"
  default     = "fyp"
}

variable "sandbox_account_id" {
  type        = string
  description = "12-digit AWS account ID of the sandbox. Used in allowed_account_ids to prevent accidental deploys to other accounts."
}

variable "alert_email" {
  type        = string
  description = "Email that receives budget alerts"
}

variable "budget_limit_usd" {
  type        = number
  description = "Monthly budget; an alert fires at 80% of this"
  default     = 30
}

variable "webhook_url" {
  type        = string
  description = "FastAPI webhook URL. Leave empty until the agent API exists: the forwarder then only logs."
  default     = ""
}

variable "hmac_ssm_param" {
  type        = string
  description = "SSM SecureString parameter name holding the HMAC secret the webhook uses to verify requests."
  default     = "/fyp/webhook-hmac-secret"
}

variable "ignored_principal_arns" {
  type        = list(string)
  description = "JSON list of principal ARNs (or session-issuer ARNs) the Forwarder skips when deciding whether to POST to the webhook. The fyp_event log line is still written so latency tests work."
  default     = []
}

variable "worker_assume_arns" {
  type        = list(string)
  description = "IAM principal ARNs (users or roles) allowed to assume orders-worker and reports-worker. Add your admin user ARN here in terraform.tfvars."
}

variable "admin_arns" {
  type        = list(string)
  description = "IAM ARNs the Enforcer must never target (break-glass, pipeline). Used in Session 3."
  default     = []
}
