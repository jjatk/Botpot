# Three functions share one bundle, built by `python scripts/build_lambda.py`:
#   ingest      (session-builder) S3 raw/ batch -> DynamoDB sessions, transcripts, stats
#   summarizer  session transcript -> Claude on Amazon Bedrock -> summary in DynamoDB
#   api         dashboard REST API behind API Gateway
# Each has its own role, scoped to what it touches, and may only write to its own log group.

data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = "${path.module}/../build/lambda"
  output_path = "${path.module}/../build/lambda.zip"
}

locals {
  lambda_assume_role = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  summarizer_name = "${local.name}-summarizer"
  ingest_timeout  = 300
}

# ---------- ingest (session-builder) ----------

resource "aws_cloudwatch_log_group" "ingest" {
  name              = "/aws/lambda/${local.name}-ingest"
  retention_in_days = 14
}

resource "aws_iam_role" "ingest" {
  name               = "${local.name}-ingest-role"
  assume_role_policy = local.lambda_assume_role
}

resource "aws_iam_role_policy" "ingest" {
  role = aws_iam_role.ingest.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.ingest.arn}:*"
      },
      {
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = ["${aws_s3_bucket.logs.arn}/raw/*", "${aws_s3_bucket.logs.arn}/geoip/*"]
      },
      {
        Effect   = "Allow"
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.logs.arn}/geoip/*"
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:BatchWriteItem"]
        Resource = aws_dynamodb_table.botpot.arn
      },
      {
        Effect   = "Allow"
        Action   = "lambda:InvokeFunction"
        Resource = aws_lambda_function.summarizer.arn
      },
    ]
  })
}

resource "aws_lambda_function" "ingest" {
  function_name    = "${local.name}-ingest"
  role             = aws_iam_role.ingest.arn
  runtime          = "python3.12"
  handler          = "ingest.handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = local.ingest_timeout # the first run also downloads the GeoIP database
  memory_size      = 1024

  ephemeral_storage {
    size = 1024 # room for the ~125 MB GeoIP database in /tmp
  }

  environment {
    variables = {
      TABLE_NAME          = aws_dynamodb_table.botpot.name
      GEOIP_BUCKET        = aws_s3_bucket.logs.id
      SUMMARIZER_FUNCTION = aws_lambda_function.summarizer.function_name
      # A batch claimed longer ago than this was abandoned (timeout/crash); a retry may redo it.
      CLAIM_STALE_SECONDS = tostring(local.ingest_timeout + 30)
    }
  }

  depends_on = [aws_cloudwatch_log_group.ingest]
}

# ---------- summarizer ----------

resource "aws_cloudwatch_log_group" "summarizer" {
  name              = "/aws/lambda/${local.summarizer_name}"
  retention_in_days = 14
}

resource "aws_iam_role" "summarizer" {
  name               = "${local.name}-summarizer-role"
  assume_role_policy = local.lambda_assume_role
}

resource "aws_iam_role_policy" "summarizer" {
  role = aws_iam_role.summarizer.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.summarizer.arn}:*"
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Query"]
        Resource = aws_dynamodb_table.botpot.arn
      },
      {
        # Claude through the Messages API on Bedrock's bedrock-mantle endpoint.
        Effect   = "Allow"
        Action   = "bedrock-mantle:CreateInference"
        Resource = "*"
      },
    ]
  })
}

resource "aws_lambda_function" "summarizer" {
  function_name    = local.summarizer_name
  role             = aws_iam_role.summarizer.arn
  runtime          = "python3.12"
  handler          = "summarizer.handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 180
  memory_size      = 512

  environment {
    variables = {
      TABLE_NAME                = aws_dynamodb_table.botpot.name
      BEDROCK_REGION            = var.home_region
      BEDROCK_MODEL_ID          = var.bedrock_model_id
      BEDROCK_FALLBACK_MODEL_ID = var.bedrock_fallback_model_id
      BEDROCK_DAILY_LIMIT       = tostring(var.bedrock_daily_limit)
    }
  }

  depends_on = [aws_cloudwatch_log_group.summarizer]
}

# A failed summary is recorded on the session; don't let async retries spend more Bedrock calls.
resource "aws_lambda_function_event_invoke_config" "summarizer" {
  function_name          = aws_lambda_function.summarizer.function_name
  maximum_retry_attempts = 0
}

# ---------- api ----------

resource "aws_cloudwatch_log_group" "api" {
  name              = "/aws/lambda/${local.name}-api"
  retention_in_days = 14
}

resource "aws_iam_role" "api" {
  name               = "${local.name}-api-role"
  assume_role_policy = local.lambda_assume_role
}

resource "aws_iam_role_policy" "database" {
  role = aws_iam_role.api.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.api.arn}:*"
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.botpot.arn, "${aws_dynamodb_table.botpot.arn}/index/*"]
      },
    ]
  })
}

resource "aws_lambda_function" "api" {
  function_name    = "${local.name}-api"
  role             = aws_iam_role.api.arn
  runtime          = "python3.12"
  handler          = "api.lambda_handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 15
  memory_size      = 256

  environment {
    variables = {
      TABLE_NAME = aws_dynamodb_table.botpot.name
    }
  }

  depends_on = [aws_cloudwatch_log_group.api]
}
