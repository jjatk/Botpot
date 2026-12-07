terraform {
  required_version = ">= 1.9.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }

    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.0"
    }

    local = {
      source  = "hashicorp/local"
      version = "~> 2.0"
    }
  }
}

# Home region: processing, storage, API and sign-in live here. Sensors in other regions use the
# per-resource `region` argument (AWS provider v6), so no provider aliases are needed.
provider "aws" {
  region = var.home_region

  default_tags {
    tags = {
      Project     = "botpot"
      Environment = var.env
    }
  }
}

data "aws_caller_identity" "botpot_account" {}

locals {
  name       = "botpot-${var.env}"
  account_id = data.aws_caller_identity.botpot_account.account_id
}
