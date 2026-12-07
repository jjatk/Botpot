# One honeypot VM per region in var.sensor_regions: Cowrie in Docker on an EC2 instance,
# listening on 2222 (SSH) and 2223 (Telnet), and optionally reachable on 22/23 as well
# (var.expose_standard_ports). Each region gets its own small VPC, so the honeypot shares a
# network with nothing else.

locals {
  sensor_regions = toset(var.sensor_regions)
}

data "aws_ssm_parameter" "al2023" {
  for_each = local.sensor_regions
  region   = each.key
  name     = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

# Not every availability zone offers every instance type: pick one that does.
data "aws_ec2_instance_type_offerings" "sensor" {
  for_each      = local.sensor_regions
  region        = each.key
  location_type = "availability-zone"

  filter {
    name   = "instance-type"
    values = [var.sensor_instance_type]
  }
}

resource "aws_vpc" "sensor" {
  for_each             = local.sensor_regions
  region               = each.key
  cidr_block           = "10.42.0.0/24"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "${local.name}-sensor" }
}

resource "aws_internet_gateway" "sensor" {
  for_each = local.sensor_regions
  region   = each.key
  vpc_id   = aws_vpc.sensor[each.key].id
  tags     = { Name = "${local.name}-sensor" }
}

resource "aws_subnet" "sensor" {
  for_each          = local.sensor_regions
  region            = each.key
  vpc_id            = aws_vpc.sensor[each.key].id
  cidr_block        = "10.42.0.0/25"
  availability_zone = sort(data.aws_ec2_instance_type_offerings.sensor[each.key].locations)[0]
  tags              = { Name = "${local.name}-sensor" }
}

resource "aws_route_table" "sensor" {
  for_each = local.sensor_regions
  region   = each.key
  vpc_id   = aws_vpc.sensor[each.key].id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.sensor[each.key].id
  }

  tags = { Name = "${local.name}-sensor" }
}

resource "aws_route_table_association" "sensor" {
  for_each       = local.sensor_regions
  region         = each.key
  subnet_id      = aws_subnet.sensor[each.key].id
  route_table_id = aws_route_table.sensor[each.key].id
}

resource "aws_security_group" "sensor" {
  for_each    = local.sensor_regions
  region      = each.key
  name        = "${local.name}-sensor"
  description = "Botpot honeypot: only Cowrie is reachable; no real SSH"
  vpc_id      = aws_vpc.sensor[each.key].id

  ingress {
    description = "Cowrie SSH (2222) and Telnet (2223) honeypot"
    from_port   = 2222
    to_port     = 2223
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # var.expose_standard_ports: Docker forwards 22 -> Cowrie 2222 and 23 -> Cowrie 2223.
  dynamic "ingress" {
    for_each = var.expose_standard_ports ? [1] : []
    content {
      description = "Standard SSH (22) and Telnet (23) ports, forwarded to Cowrie"
      from_port   = 22
      to_port     = 23
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }

  egress {
    description = "HTTPS: S3, SSM, Docker Hub, package repositories"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "HTTP: Cowrie emulated wget/curl fetching attacker payloads"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# Minimal instance policy: the sensor can add log files under its own raw/<region>/ prefix and
# register with Session Manager. It cannot read, list or delete anything.
resource "aws_iam_role" "sensor" {
  for_each = local.sensor_regions
  name     = "${local.name}-sensor-${each.key}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "sensor" {
  for_each = local.sensor_regions
  name     = "minimal-sensor"
  role     = aws_iam_role.sensor[each.key].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ShipLogsToOwnPrefixOnly"
        Effect   = "Allow"
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.logs.arn}/raw/${each.key}/*"
      },
      {
        Sid    = "SessionManagerShellOnly"
        Effect = "Allow"
        Action = [
          "ssm:UpdateInstanceInformation",
          "ssmmessages:CreateControlChannel",
          "ssmmessages:CreateDataChannel",
          "ssmmessages:OpenControlChannel",
          "ssmmessages:OpenDataChannel",
        ]
        Resource = "*"
      },
    ]
  })
}

resource "aws_iam_instance_profile" "sensor" {
  for_each = local.sensor_regions
  name     = "${local.name}-sensor-${each.key}"
  role     = aws_iam_role.sensor[each.key].name
}

resource "aws_instance" "sensor" {
  for_each                    = local.sensor_regions
  region                      = each.key
  ami                         = data.aws_ssm_parameter.al2023[each.key].value
  instance_type               = var.sensor_instance_type
  subnet_id                   = aws_subnet.sensor[each.key].id
  vpc_security_group_ids      = [aws_security_group.sensor[each.key].id]
  iam_instance_profile        = aws_iam_instance_profile.sensor[each.key].name
  associate_public_ip_address = true

  # replace(): a Windows checkout may have CRLF line endings, which bash on the VM rejects.
  user_data = replace(templatefile("${path.module}/../sensor/user_data.sh.tftpl", {
    cowrie_image = var.cowrie_image
    hostname     = var.honeypot_hostname
    agent_py     = file("${path.module}/../sensor/agent.py")
    bucket       = aws_s3_bucket.logs.id
    region       = each.key
    home_region  = var.home_region
    interval     = var.agent_interval_seconds
    std_ports    = var.expose_standard_ports
  }), "\r\n", "\n")
  user_data_replace_on_change = true

  # IMDSv2 only, hop limit 1: processes in the Cowrie container can't fetch the role's credentials.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = 10
    encrypted   = true
  }

  credit_specification {
    cpu_credits = "standard"
  }

  tags = { Name = "${local.name}-sensor-${each.key}" }

  lifecycle {
    ignore_changes = [ami] # don't replace the honeypot every time Amazon publishes a new AMI
  }

  depends_on = [aws_route_table_association.sensor, aws_iam_role_policy.sensor]
}
