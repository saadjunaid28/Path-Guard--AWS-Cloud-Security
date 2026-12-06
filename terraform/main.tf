terraform {
  required_version = ">= 1.5.0"
  required_providers { aws = { source = "hashicorp/aws", version = "~> 5.0" } }
}
provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  endpoints { s3 = "http://localhost:4566" }
}
resource "aws_s3_bucket" "customer_data" {
  bucket = "pathguard-demo-customer-data"
  tags = { Name = "Customer data", pathguard_crown_jewel = "true" }
}
