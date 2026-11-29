# Cognito user pool
resource "aws_cognito_user_pool" "botpot" {
  name = "botpot-dev-users"

  username_attributes      = ["email"]
  auto_verified_attributes = ["email"]
  user_pool_tier           = "ESSENTIALS"

  admin_create_user_config {
    allow_admin_create_user_only = true
  }
}

# Allows the website to connect to Cognito
resource "aws_cognito_user_pool_client" "botpot" {
  name         = "botpot-web-client"
  user_pool_id = aws_cognito_user_pool.botpot.id

  generate_secret = false

  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = ["openid", "email", "profile"]

  supported_identity_providers = ["COGNITO"]

  callback_urls = ["http://localhost:5173/"]
  logout_urls   = ["http://localhost:5173/"]
}

# Cognito login page
data "aws_caller_identity" "botpot_account" {}

resource "aws_cognito_user_pool_domain" "botpot" {
  domain                = "botpot-dev-${data.aws_caller_identity.botpot_account.account_id}"
  user_pool_id          = aws_cognito_user_pool.botpot.id
  managed_login_version = 2
}

resource "aws_cognito_managed_login_branding" "botpot" {
  client_id                   = aws_cognito_user_pool_client.botpot.id
  user_pool_id                = aws_cognito_user_pool.botpot.id
  use_cognito_provided_values = true

  depends_on = [aws_cognito_user_pool_domain.botpot]
}

# admin group
resource "aws_cognito_user_group" "admin" {
  name         = "admin"
  user_pool_id = aws_cognito_user_pool.botpot.id
}
