# One on-demand table for everything the dashboard reads; key layout in lambdas/common.py.
resource "aws_dynamodb_table" "botpot" {
  name         = local.name
  billing_mode = "PAY_PER_REQUEST"

  hash_key  = "pk"
  range_key = "sk"

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  attribute {
    name = "gsi1pk"
    type = "S"
  }

  attribute {
    name = "gsi1sk"
    type = "S"
  }

  # Newest sessions first: gsi1pk = "SESSIONS", gsi1sk = "<start time>#<session id>".
  global_secondary_index {
    name            = "gsi1"
    projection_type = "ALL"

    key_schema {
      attribute_name = "gsi1pk"
      key_type       = "HASH"
    }

    key_schema {
      attribute_name = "gsi1sk"
      key_type       = "RANGE"
    }
  }

  # Expires "already processed" markers and old quota counters.
  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }
}
