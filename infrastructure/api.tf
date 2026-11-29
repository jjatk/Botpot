resource "aws_apigatewayv2_api" "botpot" {
  name          = "botpot-dev-api"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_integration" "lambda" {
  api_id                 = aws_apigatewayv2_api.botpot.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.api.invoke_arn
  integration_method     = "POST"
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_authorizer" "cognito" {
  api_id           = aws_apigatewayv2_api.botpot.id
  authorizer_type  = "JWT"
  identity_sources = ["$request.header.Authorization"]
  name             = "botpot-cognito"

  jwt_configuration {
    audience = [aws_cognito_user_pool_client.botpot.id]
    issuer   = "https://${aws_cognito_user_pool.botpot.endpoint}"
  }
}

resource "aws_apigatewayv2_route" "health" {
  api_id    = aws_apigatewayv2_api.botpot.id
  route_key = "GET /v1/health"
  target    = "integrations/${aws_apigatewayv2_integration.lambda.id}"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.botpot.id
  name        = "$default"
  auto_deploy = true
}

resource "aws_lambda_permission" "gateway" {
  statement_id  = "AllowAPIGateway"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.api.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.botpot.execution_arn}/*/*"
}

resource "aws_apigatewayv2_route" "session" {
  api_id    = aws_apigatewayv2_api.botpot.id
  route_key = "GET /v1/sessions/{id}"
  target    = "integrations/${aws_apigatewayv2_integration.lambda.id}"

  authorization_type   = "JWT"
  authorizer_id        = aws_apigatewayv2_authorizer.cognito.id
  authorization_scopes = ["openid"]
}
