import math

from hypothesis import given
from hypothesis import strategies as st

from cloudshield.graph.store import Edge, Node
from cloudshield.risk.paths import MAX_HOPS, choke_points, find_attack_paths, level_of
from cloudshield.risk.score import WEIGHTS, security_score

severity = st.sampled_from(sorted(WEIGHTS))
results = st.lists(st.tuples(severity, st.sampled_from(["pass", "fail", "unknown", "suppressed", "not_applicable"])), min_size=1, max_size=30)


def test_score_matches_the_documented_formula():
    s = security_score([("critical", "fail"), ("high", "pass"), ("high", "pass"), ("low", "unknown")], worst_path=50)
    assert s["pass_rate"] == 0.5
    assert s["score"] == round(100 * 0.5 * (1 - 0.3 * 0.5), 1) == 42.5
    assert s["coverage"] == 0.75


def test_nothing_evaluated_is_no_score_rather_than_a_perfect_one():
    assert security_score([("high", "unknown")])["score"] is None


@given(results, st.floats(0, 100), st.integers(0, 29))
def test_fixing_a_check_never_lowers_the_score(items, worst, index):
    i = index % len(items)
    if items[i][1] != "fail":
        return
    fixed = [*items[:i], (items[i][0], "pass"), *items[i + 1:]]
    assert security_score(fixed, worst)["score"] >= security_score(items, worst)["score"]


@given(results, st.floats(0, 100), st.floats(0, 100))
def test_closing_a_path_never_lowers_the_score(items, a, b):
    low, high = security_score(items, max(a, b))["score"], security_score(items, min(a, b))["score"]
    assert (low is None and high is None) or low <= high


@given(results, st.floats(0, 100))
def test_score_stays_in_range(items, worst):
    score = security_score(items, worst)["score"]
    assert score is None or 0 <= score <= 100


def node(uid, sensitivity=None):
    return Node(uid, "x", uid, "data", {} if sensitivity is None else {"sensitivity": sensitivity, "sensitivity_reason": "test"})


def test_path_score_is_sensitivity_times_step_likelihoods():
    nodes = [node("internet"), node("vm"), node("role"), node("db", 0.9)]
    edges = [Edge("internet", "vm", "network", 0.8), Edge("vm", "role", "runs as", 0.9), Edge("role", "db", "can read", 1.0)]
    (path,) = find_attack_paths(nodes, edges)
    assert path["score"] == round(100 * 0.9 * 0.8 * 0.9 * 1.0, 1)
    assert path["nodes"] == ["internet", "vm", "role", "db"]


def test_the_most_likely_route_wins_even_when_it_is_longer():
    nodes = [node(n) for n in ("internet", "vm", "a", "b")] + [node("db", 1.0)]
    edges = [Edge("internet", "vm", "n", 1.0), Edge("vm", "db", "direct", 0.2), Edge("vm", "a", "x", 0.9), Edge("a", "b", "x", 0.9), Edge("b", "db", "x", 0.9)]
    assert find_attack_paths(nodes, edges)[0]["nodes"] == ["internet", "vm", "a", "b", "db"]


def test_structural_edges_and_dull_targets_make_no_path():
    nodes = [node("internet"), node("vm"), node("logs", 0.1), node("db", 1.0)]
    assert find_attack_paths(nodes, [Edge("internet", "vm", "n", 1.0), Edge("vm", "logs", "x", 1.0), Edge("vm", "db", "same subnet", 0.0)]) == []


def test_cycles_terminate_and_long_chains_are_cut():
    names = [f"n{i}" for i in range(MAX_HOPS + 2)]
    nodes = [node("internet"), *(node(n) for n in names), node("db", 1.0)]
    edges = [Edge("internet", names[0], "n", 1.0), Edge(names[1], names[0], "back", 1.0), *(Edge(a, b, "x", 1.0) for a, b in zip(names, names[1:], strict=False)), Edge(names[-1], "db", "x", 1.0)]
    assert find_attack_paths(nodes, edges) == []


@given(st.dictionaries(st.tuples(st.integers(0, 5), st.integers(1, 5)), st.floats(0.1, 1.0), max_size=15))
def test_search_agrees_with_trying_every_simple_path(links):
    names = ["internet", "a", "b", "c", "d", "db"]
    edges = [Edge(names[s], names[t], "x", p) for (s, t), p in links.items() if s != t]
    nodes = [*(node(n) for n in names[:-1]), node("db", 1.0)]

    def best(at, seen):
        if at == "db":
            return 1.0
        return max((e.likelihood * best(e.dst, seen | {e.dst}) for e in edges if e.src == at and e.dst not in seen), default=0.0)

    found = max((p["score"] for p in find_attack_paths(nodes, edges)), default=0.0)
    expected = 100 * best("internet", {"internet"})
    assert math.isclose(found, expected if expected >= 5 else 0.0, abs_tol=0.06) or abs(expected - 5) < 0.06


def test_choke_point_is_the_shared_step():
    nodes = [node("internet"), node("vm"), node("role"), node("a", 1.0), node("b", 1.0)]
    edges = [Edge("internet", "vm", "n", 0.8), Edge("vm", "role", "runs as", 1.0), Edge("role", "a", "read", 1.0), Edge("role", "b", "read", 1.0)]
    top = choke_points(find_attack_paths(nodes, edges))
    assert {(top[0]["src"], top[0]["dst"]), (top[1]["src"], top[1]["dst"])} == {("internet", "vm"), ("vm", "role")}
    assert top[0]["paths"] == 2


def test_levels():
    assert [level_of(s) for s in (90, 70, 55, 20, 6)] == ["critical", "critical", "high", "medium", "low"]
