"""Scan timing on a synthetic AWS inventory: python -m cloudshield.bench --resources 10000"""

from __future__ import annotations

import argparse
import json
import platform
import random
import statistics
import tempfile
import time
from pathlib import Path

from .db import Database
from .graph.store import SqliteGraphStore
from .model import Resource, Snapshot
from .policy.loader import load_policies
from .scanner import Scanner
from .settings import Settings

ACCOUNT = "111122223333"
# Share of each type, loosely shaped like a mid-sized account. The rest is made of volumes.
MIX = {"aws.s3.bucket": 0.12, "aws.ec2.instance": 0.25, "aws.ec2.security_group": 0.15, "aws.iam.role": 0.04, "aws.iam.user": 0.02, "aws.lambda.function": 0.08, "aws.rds.instance": 0.02, "aws.secretsmanager.secret": 0.04}


def synthetic(count: int, seed: int = 7) -> list[Resource]:
    rng = random.Random(seed)
    out: list[Resource] = []

    def add(uid: str, kind: str, name: str, config: dict) -> None:
        out.append(Resource(uid, "aws", kind, name, ACCOUNT, "eu-west-1", config))

    numbers = {kind: max(1, round(count * share)) for kind, share in MIX.items()}
    arn = lambda service, rest: f"arn:aws:{service}:eu-west-1:{ACCOUNT}:{rest}"  # noqa: E731
    for i in range(numbers["aws.ec2.security_group"]):
        world = rng.random() < 0.15
        add(arn("ec2", f"security-group/sg-{i}"), "aws.ec2.security_group", f"group-{i}", {
            "group_id": f"sg-{i}", "vpc_id": "vpc-1", "is_default": False, "egress": [],
            "ingress": [{"protocol": "tcp", "from_port": p, "to_port": p, "sources": ["0.0.0.0/0" if world else "10.0.0.0/8"]} for p in rng.sample((22, 80, 443, 5432, 8080), 2)],
        })
    roles = []
    for i in range(numbers["aws.iam.role"]):
        service = rng.choice(("ec2.amazonaws.com", "lambda.amazonaws.com"))
        prefix = rng.randrange(40)
        statements = [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": f"arn:aws:s3:::team-{prefix}-*/*"}, {"Effect": "Allow", "Action": "logs:*", "Resource": "*"}]
        if rng.random() < 0.05:
            statements.append({"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"})
        roles.append(f"arn:aws:iam::{ACCOUNT}:role/role-{i}")
        add(roles[-1], "aws.iam.role", f"role-{i}", {
            "trust_policy": {"Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}, "attached_policies": [], "instance_profiles": [], "permissions_boundary": None,
            "inline_policies": [{"name": "app", "document": {"Statement": statements}}],
        })
    for i in range(numbers["aws.iam.user"]):
        add(f"arn:aws:iam::{ACCOUNT}:user/user-{i}", "aws.iam.user", f"user-{i}", {
            "console_access": True, "mfa_enabled": rng.random() < 0.9, "access_keys": [], "attached_policies": [], "groups": [], "permissions_boundary": None,
            "inline_policies": [{"name": "self", "document": {"Statement": [{"Effect": "Allow", "Action": ["ec2:Describe*", "s3:List*"], "Resource": "*"}]}}],
        })
    for i in range(numbers["aws.s3.bucket"]):
        name = f"team-{rng.randrange(40)}-{'customer-' if rng.random() < 0.2 else ''}data-{i}"
        public = rng.random() < 0.03
        add(f"arn:aws:s3:::{name}", "aws.s3.bucket", name, {
            "acl": [], "policy": {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{name}/*"}]} if public else None,
            "public_access_block": None if public else dict.fromkeys(("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"), True),
            "account_public_access_block": None, "object_ownership": "BucketOwnerEnforced", "encryption": {"algorithm": "AES256", "kms_key_id": None},
            "versioning": {"status": rng.choice(("Enabled", "Off")), "mfa_delete": False}, "logging": {"enabled": False, "target_bucket": None},
        })
    for i in range(numbers["aws.ec2.instance"]):
        add(arn("ec2", f"instance/i-{i}"), "aws.ec2.instance", f"vm-{i}", {
            "instance_id": f"i-{i}", "state": "running", "public_ip": "203.0.113.1" if rng.random() < 0.1 else None, "subnet_id": None, "vpc_id": "vpc-1",
            "security_groups": [f"sg-{rng.randrange(numbers['aws.ec2.security_group'])}"], "role": rng.choice(roles), "imds": {"enabled": True, "tokens_required": rng.random() < 0.7},
        })
    for i in range(numbers["aws.lambda.function"]):
        add(arn("lambda", f"function:fn-{i}"), "aws.lambda.function", f"fn-{i}", {"role": rng.choice(roles), "policy": None, "url_auth": None})
    for i in range(numbers["aws.rds.instance"]):
        add(arn("rds", f"db:db-{i}"), "aws.rds.instance", f"db-{i}", {"port": 5432, "publicly_accessible": False, "storage_encrypted": rng.random() < 0.9, "backup_retention_days": 7, "auto_minor_version_upgrade": True, "security_groups": []})
    for i in range(numbers["aws.secretsmanager.secret"]):
        add(arn("secretsmanager", f"secret:s-{i}"), "aws.secretsmanager.secret", f"s-{i}", {"rotation_enabled": False, "policy": None})
    for i in range(count - len(out)):
        add(arn("ec2", f"volume/vol-{i}"), "aws.ec2.volume", f"vol-{i}", {"encrypted": rng.random() < 0.8, "attached_to": []})
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--resources", type=int, default=10000)
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    settings = Settings()
    resources = synthetic(args.resources)
    with tempfile.TemporaryDirectory() as folder:
        db = Database(Path(folder) / "bench.db")
        db.run("INSERT INTO accounts (provider, name, mode, created_at) VALUES ('aws', 'synthetic', 'demo', '2026-01-01')")
        scanner = Scanner(db, SqliteGraphStore(db.connect), load_policies(settings.policy_dir), settings.policy_dir / "aws_escalation.yaml", lambda _: Snapshot(ACCOUNT, "aws", resources))
        durations = []
        for _ in range(args.runs + 1):
            started = time.perf_counter()
            scan = scanner.run("bench")
            durations.append(time.perf_counter() - started)
        row = db.one("SELECT status, summary FROM scans WHERE id = ?", scan)
        summary = json.loads(row["summary"])
        print(json.dumps({
            "machine": platform.platform(), "python": platform.python_version(), "resources": len(resources), "status": row["status"],
            "checks_evaluated": sum(summary["counts"].values()), "attack_paths": summary["attack_paths"],
            "graph_edges": db.value("SELECT COUNT(*) FROM graph_edges WHERE graph_id = ?", str(scan)),
            "first_scan_s": round(durations[0], 2), "rescan_median_s": round(statistics.median(durations[1:]), 2), "last_scan_steps_ms": summary["timings_ms"],
        }, indent=2))


if __name__ == "__main__":
    main()
