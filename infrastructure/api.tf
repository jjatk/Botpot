resource "aws_apigatewayv2_api" "botpot" {
  name          = "${local.name}-api"
  protocol_type = "HTTP"

  # The dashboard runs in a browser on var.dashboard_origin and calls this API directly.
  cors_configuration {
    allow_origins = [var.dashboard_origin]
    allow_methods = ["GET", "OPTIONS"]
    allow_headers = ["authorization", "content-type"]
    max_age       = 3600
  }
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

# Public: sensor liveness only (no IP addresses).
resource "aws_apigatewayv2_route" "health" {
  api_id    = aws_apigatewayv2_api.botpot.id
  route_key = "GET /v1/health"
  target    = "integrations/${aws_apigatewayv2_integration.lambda.id}"
}

# Everything else needs a Cognito access token.
resource "aws_apigatewayv2_route" "protected" {
  for_each = toset([
    "GET /v1/sensors",
    "GET /v1/sessions",
    "GET /v1/sessions/{id}",
    "GET /v1/stats/{name}",
  ])

  api_id    = aws_apigatewayv2_api.botpot.id
  route_key = each.value
  target    = "integrations/${aws_apigatewayv2_integration.lambda.id}"

  authorization_type   = "JWT"
  authorizer_id        = aws_apigatewayv2_authorizer.cognito.id
  authorization_scopes = ["openid"]
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.botpot.id
  name        = "$default"
  auto_deploy = true

  default_route_settings {
    throttling_burst_limit = 20
    throttling_rate_limit  = 10
  }
}

resource "aws_lambda_permission" "gateway" {
  statement_id  = "AllowAPIGateway"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.api.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.botpot.execution_arn}/*/*"
}
