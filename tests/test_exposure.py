import json

import pytest

from cloudshield.analysis.exposure import is_world_cidr, s3_exposure
from cloudshield.analysis.network import network_exposure
from conftest import POLICIES

VECTORS = json.loads((POLICIES / "conformance/exposure.json").read_text())


@pytest.mark.parametrize("case", VECTORS["s3"], ids=lambda c: c["name"])
def test_s3_exposure(case):
    got = s3_exposure(case["config"])
    assert {k: got[k] for k in case["want"]} == case["want"]


@pytest.mark.parametrize("case", VECTORS["network"], ids=lambda c: c["name"])
def test_network_exposure(case):
    got = network_exposure(case["rules"])
    assert {k: got[k] for k in case["want"]} == case["want"]


@pytest.mark.parametrize("cidr,world", [("0.0.0.0/0", True), ("::/0", True), ("0.0.0.0/1", True), ("10.0.0.0/8", False), ("8.8.8.8/32", False), ("Internet", True), ("VirtualNetwork", False), ("sg-123", False)])
def test_world_cidr(cidr, world):
    assert is_world_cidr(cidr) is world
