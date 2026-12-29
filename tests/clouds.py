"""Test doubles for the three clouds. None of them can reach a network."""

import io
import json
import time
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import boto3
import httplib2
import requests
import urllib3
from azure.core.credentials import AccessToken
from azure.core.pipeline.transport import RequestsTransport
from requests.adapters import BaseAdapter

RECORDINGS = Path(__file__).parent / "recordings"
SUBSCRIPTION = "00000000-0000-0000-0000-000000000001"
PROJECT = "larch-demo"


class FakeAzureCredential:
    def get_token(self, *scopes, **_):
        return AccessToken("not-a-token", int(time.time()) + 3600)


class _AzureAdapter(BaseAdapter):
    def __init__(self, overrides):
        super().__init__()
        self.bodies = json.loads((RECORDINGS / "azure.json").read_text())
        self.overrides = overrides

    def send(self, request, **_):
        url = urlsplit(request.url)
        key = url.path + ("?page=2" if "page=2" in url.query else "")
        response = requests.Response()
        response.request, response.url = request, request.url
        status, body = next(((s, b) for part, (s, b) in self.overrides.items() if part in key), (200, self.bodies.get(key)))
        if body is None:
            status, body = 404, {"error": {"code": "NotRecorded", "message": key}}
        response.status_code, response.reason = status, "OK"
        response.headers["Content-Type"] = "application/json"
        content = json.dumps(body).encode()
        response.raw = urllib3.HTTPResponse(io.BytesIO(content), headers={"Content-Type": "application/json"}, status=status, preload_content=False)
        return response

    def close(self):
        pass


def azure_transport(**overrides):
    session = requests.Session()
    session.mount("https://", _AzureAdapter(overrides.get("responses", {})))
    return RequestsTransport(session=session, session_owner=False)


class FakeGcpHttp:
    def __init__(self, responses=None):
        self.bodies = json.loads((RECORDINGS / "gcp.json").read_text())
        self.responses = responses or {}

    def request(self, uri, method="GET", body=None, headers=None, **_):
        url = urlsplit(uri)
        token = parse_qs(url.query).get("pageToken")
        key = f"{method} {url.scheme}://{url.netloc}{unquote(url.path)}" + (f"?pageToken={token[0]}" if token else "")
        status, payload = next(((s, b) for part, (s, b) in self.responses.items() if part in key), (200, self.bodies.get(key)))
        if payload is None:
            status, payload = 404, {"error": {"code": 404, "message": "not recorded: " + key}}
        return httplib2.Response({"status": status, "content-type": "application/json"}), json.dumps(payload).encode()


REGION = "eu-west-1"


def seed_aws(endpoint_url=None):
    """Creates a small, badly configured account in moto. The mutating calls here belong to the test, not the product."""
    client = lambda name: boto3.client(name, region_name=REGION, endpoint_url=endpoint_url)  # noqa: E731
    s3, iam, ec2 = client("s3"), client("iam"), client("ec2")
    where = {"CreateBucketConfiguration": {"LocationConstraint": REGION}}

    s3.create_bucket(Bucket="acme-customer-contracts", ObjectOwnership="ObjectWriter", **where)
    s3.put_bucket_tagging(Bucket="acme-customer-contracts", Tagging={"TagSet": [{"Key": "data-classification", "Value": "confidential"}]})
    s3.put_bucket_policy(Bucket="acme-customer-contracts", Policy=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::acme-customer-contracts/*"}]}))
    s3.create_bucket(Bucket="acme-payroll", **where)
    s3.put_public_access_block(Bucket="acme-payroll", PublicAccessBlockConfiguration=dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True))
    s3.put_bucket_versioning(Bucket="acme-payroll", VersioningConfiguration={"Status": "Enabled"})

    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName="web", AssumeRolePolicyDocument=json.dumps(trust))
    iam.put_role_policy(RoleName="web", PolicyName="data", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:Get*", "Resource": "arn:aws:s3:::acme-*/*"}]}))
    iam.create_instance_profile(InstanceProfileName="web")
    iam.add_role_to_instance_profile(InstanceProfileName="web", RoleName="web")
    iam.create_user(UserName="dana")
    iam.create_login_profile(UserName="dana", Password="Example-Passw0rd-1")
    iam.create_access_key(UserName="dana")
    own = iam.create_policy(PolicyName="dana-dev", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["iam:CreatePolicyVersion", "ec2:Describe*"], "Resource": "*"}]}))["Policy"]["Arn"]
    iam.attach_user_policy(UserName="dana", PolicyArn=own)

    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.1.0/24")["Subnet"]["SubnetId"]
    gateway = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)
    table = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
    ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)
    group = ec2.create_security_group(GroupName="web", Description="web", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    image = ec2.describe_images()["Images"][0]["ImageId"]
    ec2.run_instances(
        ImageId=image, MinCount=1, MaxCount=1, InstanceType="t3.micro", IamInstanceProfile={"Name": "web"},
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "Groups": [group], "AssociatePublicIpAddress": True}],
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "web-1"}]}],
    )
    client("rds").create_db_instance(DBInstanceIdentifier="orders", Engine="postgres", DBInstanceClass="db.t3.micro", AllocatedStorage=20, MasterUsername="app", MasterUserPassword="example-password", PubliclyAccessible=True)
    client("kms").create_key(Description="app data")
    client("secretsmanager").create_secret(Name="orders-db", SecretString="never-read-by-the-collector")
    client("cloudtrail").create_trail(Name="main", S3BucketName="acme-payroll", IsMultiRegionTrail=True)
    client("cloudtrail").start_logging(Name="main")
    role = iam.create_role(RoleName="fn", AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    client("lambda").create_function(FunctionName="resize", Runtime="python3.12", Role=role, Handler="a.b", Code={"ZipFile": b"PK\x05\x06" + b"\0" * 18}, Environment={"Variables": {"API_TOKEN": "value-must-not-be-stored"}})


def fix_public_bucket(endpoint_url=None):
    boto3.client("s3", region_name=REGION, endpoint_url=endpoint_url).put_public_access_block(
        Bucket="acme-customer-contracts",
        PublicAccessBlockConfiguration=dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True),
    )
