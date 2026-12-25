variable "policy_json" {
  description = "Output of `authorization policy terraform policy.yaml`."
  type        = string
  default     = "policy.json"
}

variable "location" {
  type    = string
  default = "westeurope"
}
