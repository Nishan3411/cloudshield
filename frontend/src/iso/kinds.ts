/** Which small building stands for which kind of resource. The website builds the same ones in 3D. */
const KIND: Record<string, string> = {
  'aws.s3.bucket': 'bucket', 'azure.storage.account': 'bucket', 'gcp.storage.bucket': 'bucket', 'aws.rds.instance': 'database', 'azure.sql.server': 'database', 'gcp.sql.instance': 'database',
  'aws.ec2.instance': 'server', 'azure.compute.vm': 'server', 'gcp.compute.instance': 'server', 'aws.lambda.function': 'function', 'aws.ec2.security_group': 'gate', 'azure.network.nsg': 'gate', 'gcp.compute.firewall': 'gate',
  'aws.ec2.subnet': 'tile', 'aws.ec2.vpc': 'court', 'gcp.compute.network': 'court', 'aws.iam.user': 'person', 'aws.iam.group': 'people', 'aws.iam.role': 'badge', 'azure.identity.principal': 'badge', 'gcp.iam.service_account': 'badge',
  admin: 'tower', 'aws.secretsmanager.secret': 'safe', 'azure.keyvault.vault': 'safe', 'aws.kms.key': 'key', 'gcp.kms.key': 'key', 'aws.cloudtrail.trail': 'sheets', 'aws.ec2.volume': 'disk', internet: 'street',
}
export const shapeOf = (kind: string) => KIND[kind] ?? 'safe'
