terraform {
  required_version = ">= 1.7"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 5.100.0"
    }
  }
}

variable "monitored_account_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.monitored_account_id))
    error_message = "Supply the twelve-digit ID of the dedicated monitored account."
  }
}

variable "pgp_public_key" {
  type        = string
  description = "Base64-encoded binary public PGP key for the canary custodian."
  validation {
    condition     = length(trimspace(var.pgp_public_key)) > 0
    error_message = "Provide the custodian's public PGP key."
  }
}

provider "aws" {
  allowed_account_ids = [var.monitored_account_id]
}

resource "aws_iam_user" "canary" {
  name = "credwatch-decoy"
}

resource "aws_iam_access_key" "canary" {
  user    = aws_iam_user.canary.name
  pgp_key = var.pgp_public_key
}

output "registered_user_arn" {
  value = aws_iam_user.canary.arn
}

output "inventory" {
  value = { canary_ids = [aws_iam_access_key.canary.id], canary_arns = [aws_iam_user.canary.arn] }
}

output "encrypted_secret" {
  value     = aws_iam_access_key.canary.encrypted_secret
  sensitive = true
}
