variable "env" {
  description = "Environment name, used in every resource name (botpot-<env>-...)."
  type        = string
  default     = "dev"
}

variable "home_region" {
  description = "Region for S3, DynamoDB, Lambda, API Gateway, Cognito and Bedrock."
  type        = string
  default     = "us-east-1"
}

variable "sensor_regions" {
  description = "One Cowrie honeypot VM is deployed in each of these regions."
  type        = list(string)
  default     = ["us-east-1"]
}

variable "sensor_instance_type" {
  description = "EC2 instance type for each sensor (x86_64)."
  type        = string
  default     = "t3.micro"
}

variable "cowrie_image" {
  description = "Cowrie Docker image (pinned)."
  type        = string
  default     = "cowrie/cowrie:3.1.10"
}

variable "honeypot_hostname" {
  description = "Hostname the fake shell shows to attackers."
  type        = string
  default     = "srv-web01"
}

variable "agent_interval_seconds" {
  description = "How often each sensor ships its logs (and heartbeat) to S3."
  type        = number
  default     = 30
}

variable "bedrock_model_id" {
  description = "Claude model on Amazon Bedrock (bedrock-mantle) that writes session summaries."
  type        = string
  default     = "anthropic.claude-opus-5-5"
}

variable "bedrock_fallback_model_id" {
  description = "Model the summarizer retries on if the main model declines a request."
  type        = string
  default     = "anthropic.claude-opus-4-8"
}

variable "bedrock_daily_limit" {
  description = "Maximum Bedrock summary calls per day (a cost guard). Cached summaries don't count."
  type        = number
  default     = 100
}

variable "dashboard_origin" {
  description = "Where the dashboard is served from (used for Cognito callbacks and API CORS)."
  type        = string
  default     = "http://localhost:5173"
}

variable "logs_force_destroy" {
  description = "Let `terraform destroy` delete the log bucket even if it still holds logs."
  type        = bool
  default     = true
}
