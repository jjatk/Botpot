output "api_url" {
  value = aws_apigatewayv2_api.botpot.api_endpoint
}

output "table_name" {
  value = aws_dynamodb_table.botpot.name
}

output "user_pool_id" {
  value = aws_cognito_user_pool.botpot.id
}

output "client_id" {
  value = aws_cognito_user_pool_client.botpot.id
}

output "cognito_domain" {
  value = "https://${aws_cognito_user_pool_domain.botpot.domain}.auth.us-east-1.amazoncognito.com"
}

output "cognito_issuer" {
  value = "https://${aws_cognito_user_pool.botpot.endpoint}"
}
