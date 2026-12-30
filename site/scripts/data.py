"""Record what the site shows, from the real scan engine and the invented account of the demo.

    .venv/bin/python site/scripts/data.py      (from the repository root, after `make scanner`)

data/model.json     every resource and relation of the demo, and its attack paths
data/cuts.json      eight fixes and what the engine finds for each of their 256 combinations
data/checks.json    the policy pack
data/terraform.json what the Terraform scanner says about the insecure and the fixed example
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from fastapi.testclient import TestClient  # noqa: E402

from cloudshield.api.app import create_app  # noqa: E402
from cloudshield.settings import Settings  # noqa: E402

PASSWORD = "only-for-this-script"
FIXES = [
    ("CS-AWS-S3-001", "halden-customer-documents"),
    ("CS-AZ-STG-001", "haldenpartners"),
    ("CS-AWS-LAM-001", "carrier-webhook"),
    ("CS-AWS-EC2-001", "bastion"),
    ("CS-AWS-EC2-002", "legacy-reporting"),
    ("CS-AZ-NET-002", "analytics-vm"),
    ("CS-GCP-NET-001", "default-allow-ssh"),
    ("CS-AWS-IAM-004", "tomas.lind"),
]


def write(name: str, data: object) -> None:
    path = ROOT / "site/data" / name
    path.write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n")
    print(f"{name}: {path.stat().st_size / 1024:.0f} KB")


def main() -> None:
    cli = ROOT / "bin/cloudshield-iac"
    with tempfile.TemporaryDirectory() as folder:
        app = create_app(Settings(data_dir=Path(folder), policy_dir=ROOT / "policies", static_dir=Path(folder) / "none", iac_scanner=cli, admin_password=PASSWORD))
        with TestClient(app, headers={"X-CloudShield": "1"}) as client:
            get = lambda path: client.get("/api/v1" + path).json()  # noqa: E731
            assert client.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD}).status_code == 200
            graph, paths, policies = get("/graph"), get("/attack-paths")["paths"], get("/policies")
            number = {n["id"]: i for i, n in enumerate(graph["nodes"])}
            write("model.json", {
                "nodes": [{"id": n["id"], "label": n["label"], "kind": n["kind"], "layer": n["layer"], "worst": n["worst"], "account": None, "attrs": {"provider": n["attrs"].get("provider", "aws")}} for n in graph["nodes"]],
                "edges": [{"src": e["src"], "dst": e["dst"], "kind": e["kind"], "likelihood": e["likelihood"]} for e in graph["edges"]],
                "paths": [{"score": p["score"], "level": p["level"], "target": number[p["target"]], "steps": [[number[s["src"]], number[s["dst"]], s["kind"]] for s in p["steps"]]} for p in paths],
            })

            open_ = get("/findings?status=open&limit=500")["items"]
            chosen = [next(f for f in open_ if (f["policy"], f["name"]) == key) for key in FIXES]
            known = [p["id"] for p in paths]
            results = []
            for bits in range(1 << len(chosen)):
                r = app.state.core.planner.preview([f["id"] for i, f in enumerate(chosen) if bits >> i & 1], suggest=False)
                left = {p["id"] for p in r["paths_left"]}
                assert left <= set(known), "a fix opened a new path, and the site cannot show that"
                results.append([r["after"]["score"], sum(1 << i for i, p in enumerate(known) if p in left), r["after"]["findings"]])
            write("cuts.json", {"fixes": [{"policy": f["policy"], "title": f["title"], "name": f["name"], "node": number.get(f["uid"], -1), "severity": f["severity"]} for f in chosen], "results": results})
            keep = ("id", "title", "severity", "provider", "resource", "category", "rationale", "remediation", "frameworks")
            write("checks.json", [{k: p[k] for k in keep} | {k: get(f"/policies/{p['id']}")[k] for k in ("when", "check")} for p in policies])
    runs = {}
    for name in ("insecure", "fixed"):
        run = subprocess.run([str(cli), "scan", "--policies", "policies", f"demo/terraform/{name}"], cwd=ROOT, capture_output=True, text=True)
        runs[name] = {"output": run.stdout.strip(), "exit": run.returncode}
    write("terraform.json", runs)


if __name__ == "__main__":
    main()
