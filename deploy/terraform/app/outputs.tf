output "name_servers" {
  description = "Add these as NS records for uni in Cloudflare to delegate subdomain"
  value       = aws_route53_zone.app.name_servers
}

output "ecr_repository_url" {
  description = "Registry path the deploy workflow pushes images to"
  value       = aws_ecr_repository.app.repository_url
}

output "github_publish_role_arn" {
  description = "Role the deploy workflow assumes through GitHub OIDC"
  value       = aws_iam_role.github_publish.arn
}

output "app_url" {
  description = "Public URL of the app"
  value       = "https://${local.domain}"
}

output "receiver_url" {
  description = "Public URL of the demo webhook receiver"
  value       = "https://${local.receiver_domain}"
}

output "instance_id" {
  description = "EC2 instance for Session Manager: aws ssm start-session --target <id>"
  value       = aws_instance.app.id
}

output "data_volume_id" {
  description = "EBS volume that holds the database; its snapshots: aws ec2 describe-snapshots --filters Name=volume-id,Values=<id>"
  value       = aws_ebs_volume.data.id
}

output "github_deploy_role_arn" {
  description = "Role the deploy job assumes through GitHub OIDC to roll out an image"
  value       = aws_iam_role.github_deploy.arn
}

output "deploy_document_name" {
  description = "SSM document the deploy job runs on the server"
  value       = aws_ssm_document.deploy_app.name
}

output "demo_password_parameters" {
  description = "Read a demo password: aws ssm get-parameter --with-decryption --query Parameter.Value --output text --name <name>"
  value = [
    aws_ssm_parameter.seed_admin_password.name,
    aws_ssm_parameter.seed_member_password.name,
    aws_ssm_parameter.seed_member2_password.name,
  ]
}
