// Words for clouds and types. Without a browser, because the website uses them while it is built.
const TYPES: Record<string, string> = {
  'aws.account': 'AWS account', 'aws.s3.bucket': 'S3 bucket', 'aws.rds.instance': 'RDS database', 'aws.ec2.instance': 'EC2 instance', 'aws.ec2.volume': 'EBS volume', 'aws.ec2.vpc': 'VPC', 'aws.ec2.subnet': 'Subnet',
  'aws.ec2.security_group': 'Security group', 'aws.ec2.region_settings': 'EC2 region settings', 'aws.iam.user': 'IAM user', 'aws.iam.role': 'IAM role', 'aws.iam.group': 'IAM group', 'aws.iam.policy': 'IAM policy', 'aws.kms.key': 'KMS key',
  'aws.lambda.function': 'Lambda function', 'aws.secretsmanager.secret': 'Secret', 'aws.cloudtrail.trail': 'CloudTrail trail', 'azure.storage.account': 'Storage account', 'azure.network.nsg': 'Network security group',
  'azure.compute.vm': 'Virtual machine', 'azure.sql.server': 'SQL server', 'azure.keyvault.vault': 'Key vault', 'azure.identity.principal': 'Azure identity', 'azure.authorization.role_definition': 'Azure role',
  'azure.authorization.role_assignment': 'Role assignment', 'gcp.storage.bucket': 'Cloud Storage bucket', 'gcp.compute.instance': 'Compute instance', 'gcp.compute.firewall': 'Firewall rule', 'gcp.compute.network': 'VPC network',
  'gcp.sql.instance': 'Cloud SQL instance', 'gcp.kms.key': 'Cloud KMS key', 'gcp.iam.service_account': 'Service account', internet: 'Internet', admin: 'Full control',
}
export const typeName = (type: string) => TYPES[type] ?? type.split('.').slice(1).join(' ').replaceAll('_', ' ')
export const PROVIDERS: Record<string, string> = { aws: 'AWS', azure: 'Azure', gcp: 'Google Cloud' }

export function show(value: unknown): string {
  if (value === undefined) return 'not set'
  if (value === null) return 'none'
  if (typeof value === 'object' && '$unknown' in value) return `not readable (${String(value.$unknown)})`
  return typeof value === 'string' ? value : JSON.stringify(value)
}

const FRAMEWORKS: Record<string, string> = { cis_aws_3_0: 'CIS AWS 3.0', cis_azure_2_0: 'CIS Azure 2.0', cis_gcp_2_0: 'CIS GCP 2.0' }
export const controls = (frameworks: Record<string, string[]> | null | undefined) => Object.entries(frameworks ?? {}).map(([f, c]) => `${FRAMEWORKS[f] ?? f} ${c.join(', ')}`).join('; ')
