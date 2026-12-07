output "api_url" {
  value = aws_apigatewayv2_api.botpot.api_endpoint
}

output "dashboard_url" {
  value = "${var.dashboard_origin}/"
}

output "table_name" {
  value = aws_dynamodb_table.botpot.name
}

output "logs_bucket" {
  value = aws_s3_bucket.logs.id
}

output "user_pool_id" {
  value = aws_cognito_user_pool.botpot.id
}

output "client_id" {
  value = aws_cognito_user_pool_client.botpot.id
}

output "cognito_domain" {
  value = "https://${aws_cognito_user_pool_domain.botpot.domain}.auth.${var.home_region}.amazoncognito.com"
}

output "cognito_issuer" {
  value = "https://${aws_cognito_user_pool.botpot.endpoint}"
}

output "summarizer_function" {
  value = aws_lambda_function.summarizer.function_name
}

output "xai_key_parameter" {
  description = "SSM SecureString the summarizer reads the xAI API key from (you create it; see docs/DEMO.md)."
  value       = local.xai_key_parameter
}

output "sensors" {
  description = "Each honeypot: where to attack it, how to probe it, and how to get a shell on the VM."
  value = {
    for region, instance in aws_instance.sensor : region => {
      public_ip      = instance.public_ip
      instance_id    = instance.id
      honeypot_ports = var.expose_standard_ports ? [22, 23, 2222, 2223] : [2222, 2223]
      ssh            = "ssh -p 2222 root@${instance.public_ip}"
      telnet         = "telnet ${instance.public_ip} 2223"
      nmap           = "nmap -Pn -sV -p 22,23,2222,2223 ${instance.public_ip}"
      admin_shell    = "aws ssm start-session --region ${region} --target ${instance.id}"
    }
  }
}
