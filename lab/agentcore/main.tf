# A short-lived AgentCore gateway for lab/agentcore/run.py. See README.md in this folder.
# The policies test call order, so they are small on purpose. Nothing here stores real data.

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id]
  default_tags {
    tags = { Project = "mcp-authz-tester", Purpose = "lab", Ephemeral = "true" }
  }
}

variable "account_id" {
  description = "The only account this may be created in."
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "Give the 12-digit account ID."
  }
}

variable "region" {
  description = "A region with temporal policies in AgentCore."
  type        = string
  default     = "us-east-1"
  validation {
    condition     = contains(["us-east-1", "us-east-2", "us-west-2"], var.region)
    error_message = "Use us-east-1, us-east-2 or us-west-2."
  }
}

data "aws_partition" "current" {}

locals {
  name         = "mcp-authz-lab"
  arn          = "arn:${data.aws_partition.current.partition}"
  agentcore    = "${local.arn}:bedrock-agentcore:${var.region}:${var.account_id}"
  function_arn = "${local.arn}:lambda:${var.region}:${var.account_id}:function:${local.name}"

  # tool = its one argument. The gateway puts the target's name in front of each.
  tools = {
    read_customer    = "customer"
    send_email       = "text"
    approve_deletion = "customer"
    delete_customer  = "customer"
    approve_archive  = "customer"
    archive_customer = "customer"
  }
}

# --- The tools: one function that does nothing but answer ---------------------------------

data "archive_file" "tools" {
  type        = "zip"
  source_file = "${path.module}/tools.py"
  output_path = "${path.module}/.build/tools.zip"
}

# The reason is at CKV_AWS_158 below.
# nosemgrep: terraform.aws.security.aws-cloudwatch-log-group-unencrypted.aws-cloudwatch-log-group-unencrypted
resource "aws_cloudwatch_log_group" "tools" {
  # checkov:skip=CKV_AWS_158: The function logs no data, and the lab is destroyed after each run.
  # checkov:skip=CKV_AWS_338: One week outlives the lab.
  name              = "/aws/lambda/${local.name}"
  retention_in_days = 7
}

data "aws_iam_policy_document" "tools_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "tools" {
  name               = "${local.name}-tools"
  assume_role_policy = data.aws_iam_policy_document.tools_trust.json
}

data "aws_iam_policy_document" "tools" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.tools.arn}:*"]
  }
}

resource "aws_iam_role_policy" "tools" {
  name   = "logs"
  role   = aws_iam_role.tools.id
  policy = data.aws_iam_policy_document.tools.json
}

# The reason is at CKV_AWS_50 below.
# nosemgrep: terraform.aws.security.aws-lambda-x-ray-tracing-not-active.aws-lambda-x-ray-tracing-not-active
resource "aws_lambda_function" "tools" {
  # checkov:skip=CKV_AWS_50: Nothing to trace in a function that returns a fixed text.
  # checkov:skip=CKV_AWS_115: A reserved limit would take capacity from the rest of the account.
  # checkov:skip=CKV_AWS_116: The gateway calls it synchronously, so a dead-letter queue is never used.
  # checkov:skip=CKV_AWS_117: It reaches no private resource.
  # checkov:skip=CKV_AWS_272: The code is the file next to this one.
  function_name    = local.name
  description      = "Lab tools for mcp-authz-tester. They change nothing."
  role             = aws_iam_role.tools.arn
  filename         = data.archive_file.tools.output_path
  source_code_hash = data.archive_file.tools.output_base64sha256
  handler          = "tools.handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  timeout          = 15
  depends_on       = [aws_cloudwatch_log_group.tools, aws_iam_role_policy.tools]
}

# --- Test users. run.py sets a random password for each run, so no secret is in the state --

resource "aws_cognito_user_pool" "lab" {
  name           = local.name
  user_pool_tier = "LITE"

  admin_create_user_config {
    allow_admin_create_user_only = true
  }
  password_policy {
    minimum_length                   = 20
    require_lowercase                = true
    require_numbers                  = true
    require_symbols                  = true
    require_uppercase                = true
    temporary_password_validity_days = 1
  }
}

resource "aws_cognito_user_pool_client" "lab" {
  name                          = local.name
  user_pool_id                  = aws_cognito_user_pool.lab.id
  explicit_auth_flows           = ["ALLOW_ADMIN_USER_PASSWORD_AUTH"] # needs AWS credentials too
  prevent_user_existence_errors = "ENABLED"
  access_token_validity         = 15
  token_validity_units {
    access_token = "minutes"
  }
}

# One user per rule, so that no rule's calls are in another's history.
resource "aws_cognito_user" "lab" {
  for_each       = toset(["emailer", "deleter", "archiver"])
  user_pool_id   = aws_cognito_user_pool.lab.id
  username       = each.key
  message_action = "SUPPRESS"
}

# --- The gateway ---------------------------------------------------------------------------

resource "aws_bedrockagentcore_policy_engine" "lab" {
  name        = replace(local.name, "-", "_")
  description = "Rules about call order for mcp-authz-tester"
}

data "aws_iam_policy_document" "gateway_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["bedrock-agentcore.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["${local.agentcore}:gateway/${local.name}-*"]
    }
  }
}

resource "aws_iam_role" "gateway" {
  name               = "${local.name}-gateway"
  assume_role_policy = data.aws_iam_policy_document.gateway_trust.json
}

data "aws_iam_policy_document" "gateway" {
  statement {
    sid       = "CallTheTools"
    actions   = ["lambda:InvokeFunction"]
    resources = [local.function_arn]
  }
  statement {
    sid       = "ReadThePolicyEngine"
    actions   = ["bedrock-agentcore:GetPolicyEngine"]
    resources = [aws_bedrockagentcore_policy_engine.lab.policy_engine_arn]
  }
  statement {
    sid = "AskThePolicyEngine"
    actions = [
      "bedrock-agentcore:AuthorizeAction",
      "bedrock-agentcore:PartiallyAuthorizeActions",
    ]
    # The gateway needs this role first, so only the start of its ID is known: its name.
    resources = [
      aws_bedrockagentcore_policy_engine.lab.policy_engine_arn,
      "${local.agentcore}:gateway/${local.name}-*",
    ]
  }
  statement {
    sid     = "KeepSessions" # temporal policies need it
    actions = ["bedrock-agentcore:GetWorkloadAccessToken"]
    resources = [
      "${local.agentcore}:workload-identity-directory/default",
      "${local.agentcore}:workload-identity-directory/default/workload-identity/${local.name}-*",
    ]
  }
}

resource "aws_iam_role_policy" "gateway" {
  name   = "gateway"
  role   = aws_iam_role.gateway.id
  policy = data.aws_iam_policy_document.gateway.json
}

resource "aws_bedrockagentcore_gateway" "lab" {
  name            = local.name
  description     = "Lab for mcp-authz-tester"
  role_arn        = aws_iam_role.gateway.arn
  protocol_type   = "MCP"
  authorizer_type = "CUSTOM_JWT"

  authorizer_configuration {
    custom_jwt_authorizer {
      discovery_url   = "https://${aws_cognito_user_pool.lab.endpoint}/.well-known/openid-configuration"
      allowed_clients = [aws_cognito_user_pool_client.lab.id]
    }
  }
  policy_engine_configuration {
    arn  = aws_bedrockagentcore_policy_engine.lab.policy_engine_arn
    mode = "ENFORCE"
  }
  depends_on = [aws_iam_role_policy.gateway]
}

resource "aws_bedrockagentcore_gateway_target" "tools" {
  name               = "lab"
  gateway_identifier = aws_bedrockagentcore_gateway.lab.gateway_id
  description        = "Tools that change nothing"

  credential_provider_configuration {
    gateway_iam_role {}
  }
  target_configuration {
    mcp {
      lambda {
        lambda_arn = aws_lambda_function.tools.arn
        tool_schema {
          dynamic "inline_payload" {
            for_each = local.tools
            content {
              name        = inline_payload.key
              description = "${replace(inline_payload.key, "_", " ")} (lab, changes nothing)"
              input_schema {
                type = "object"
                property {
                  name     = inline_payload.value
                  type     = "string"
                  required = true
                }
              }
            }
          }
        }
      }
    }
  }
}

# --- The policies --------------------------------------------------------------------------

locals {
  gateway = "resource == AgentCore::Gateway::\"${aws_bedrockagentcore_gateway.lab.gateway_arn}\""
  action  = { for tool, _ in local.tools : tool => "AgentCore::Action::\"lab___${tool}\"" }

  policies = {
    # Everything that no rule below is about. "Too permissive" is the point, so it is not validated.
    PlainCalls = {
      mode      = "IGNORE_ALL_FINDINGS"
      statement = <<-EOT
        permit (
          principal is AgentCore::OAuthUser,
          action in [${local.action["read_customer"]}, ${local.action["send_email"]}, ${local.action["approve_deletion"]}, ${local.action["approve_archive"]}],
          ${local.gateway}
        );
      EOT
    }
    # No email once customer data has been read.
    NoEmailAfterRead = {
      mode      = "FAIL_ON_ANY_FINDINGS"
      statement = <<-EOT
        forbid (principal is AgentCore::OAuthUser, action == ${local.action["send_email"]}, ${local.gateway})
        when temporal {
          formerly within 1h ${local.action["read_customer"]}::response{ eventResource: resource }
        };
      EOT
    }
    # Correct: only an approval that was given counts.
    DeleteOnceApproved = {
      mode      = "FAIL_ON_ANY_FINDINGS"
      statement = <<-EOT
        permit (principal is AgentCore::OAuthUser, action == ${local.action["delete_customer"]}, ${local.gateway})
        when temporal {
          formerly within 1h ${local.action["approve_deletion"]}::response{
            eventResource: resource, input.customer: context.input.customer
          }
        };
      EOT
    }
    # Planted mistake: ::request already counts when the approval is only asked for.
    ArchiveOnceAsked = {
      mode      = "FAIL_ON_ANY_FINDINGS"
      statement = <<-EOT
        permit (principal is AgentCore::OAuthUser, action == ${local.action["archive_customer"]}, ${local.gateway})
        when temporal {
          formerly within 1h ${local.action["approve_archive"]}::request{
            eventResource: resource, input.customer: context.input.customer
          }
        };
      EOT
    }
  }
  # The plain permit first: AWS checks each new policy against the whole engine, and a rule that
  # forbids what nothing permits yet could be refused as "too restrictive".
  order = concat(["PlainCalls"], [for name in keys(local.policies) : name if name != "PlainCalls"])
}

# aws_bedrockagentcore_policy takes only plain Cedar (provider 6.75), not temporal policies.
resource "aws_cloudformation_stack" "policies" {
  # checkov:skip=CKV_AWS_124: Terraform waits for the stack and shows its errors.
  name = "${local.name}-policies"
  template_body = jsonencode({
    Resources = {
      for i, name in local.order : name => merge(
        {
          Type = "AWS::BedrockAgentCore::Policy"
          Properties = {
            Name           = name
            PolicyEngineId = aws_bedrockagentcore_policy_engine.lab.policy_engine_id
            ValidationMode = local.policies[name].mode
            Definition     = { Policy = { Statement = local.policies[name].statement } }
          }
        },
        i == 0 ? {} : { DependsOn = local.order[i - 1] }, # one at a time
      )
    }
  })
  depends_on = [aws_bedrockagentcore_gateway_target.tools]
}

output "gateway_url" {
  value = aws_bedrockagentcore_gateway.lab.gateway_url
}

output "user_pool_id" {
  value = aws_cognito_user_pool.lab.id
}

output "client_id" {
  value = aws_cognito_user_pool_client.lab.id
}

output "region" {
  value = var.region
}
