# Architecture

This document explains how the engine reaches its answers. For setup see the [README](../README.md), for running it as a service [DEPLOYMENT](DEPLOYMENT.md).

## A scan, step by step

```mermaid
sequenceDiagram
    participant S as Scanner
    participant C as Collectors
    participant A as Analysis
    participant D as SQLite
    S->>C: collect each account (read-only)
    C-->>S: snapshots, refused calls, complete yes/no
    S->>A: resources
    A->>A: derive facts (exposure, network, age)
    A->>A: evaluate 65 policies
    A->>A: IAM model, access matrix, escalation
    A->>A: graph, attack paths, score
    S->>D: one transaction: inventory, versions, findings, graph, score
```

`scanner.analyse` is a pure function from resources to results, with no database, clock or network. That is what the tests and the benchmark call. Everything a scan learned is written in one transaction, so a reader never sees half a scan and a killed process leaves the previous one intact.

A live collector does not stop at a refused call. It records the call, puts an unknown marker where the value would have been, and marks the snapshot incomplete if a listing failed. Resources missing from an incomplete snapshot are **not** treated as deleted, and their findings stay open.

## Resources

Every collector produces the same shape: provider, type, unique ID, name, account, region, tags and a normalised configuration. The Terraform scanner maps HCL and plan JSON to the same shape, which is why one policy pack serves both.

Two absent values are different:

- `null` means the cloud said the setting is not set.
- A missing key, or `{"$unknown": "reason"}`, means nobody knows.

A new version of a resource is stored only when the hash of its configuration changes. The version list is the history shown in the inventory, and the drift view between two scans is derived from it.

## Policies are data

A policy in `policies/` has an ID, resource type, severity, rationale, remediation (CLI and Terraform), optional CIS references, a check, and at least one passing and one failing example:

```yaml
check:
  all:
    - {path: exposure.public_read, eq: false}
    - {path: exposure.public_list, eq: false}
```

Checks combine comparisons with `all`, `any`, `not`, `every` and `some`, over paths into the configuration or into derived facts such as `exposure`. They are validated when the pack is loaded: a mistyped operator stops the start instead of silently never matching.

### Three-valued logic

Posture tools often run with fewer permissions than they need. If a missing permission turned into a pass, the tool would give false assurance; if it turned into a fail, it would be noise. Checks therefore use Kleene logic with a third value, unknown. `false and unknown` is false, `true and unknown` is unknown. An unknown result:

- never opens a finding and never resolves one,
- is left out of the pass rate, and
- lowers the coverage figure shown beside the score.

### Two engines, one meaning

The Python engine evaluates live inventory. The Go scanner evaluates Terraform in CI, where one static binary is easier to install than a Python environment. Two implementations of one language drift apart unless something stops them, so:

- `policies/conformance/expressions.json` and `exposure.json` hold cases that both test suites run,
- both suites run every passing and failing example of every policy, and
- the Go suite scans the Terraform remediation of each policy and requires it to pass that policy.

The conformance cases found a real difference during development: an operator that one validator did not list.

CIS identifiers are attached only where the match is certain. Other checks say "not mapped". No benchmark text is included.

## Is a bucket public?

`analysis/exposure.py` combines four things, because looking at any one of them alone gives wrong answers:

| Input | Effect |
|---|---|
| ACL grants to AllUsers or AuthenticatedUsers | public, unless `ignore_public_acls` or ACLs are disabled by object ownership |
| Bucket policy with a public principal | public, unless a condition narrows it to known accounts, networks or endpoints, or `restrict_public_buckets` is on |
| Public access block on the bucket | combined with the account's block; either one is enough |
| Explicit deny | removes the grant if it covers it |

The two `block_*` settings stop new public grants but do not neutralise existing ones, so they do not make an exposed bucket private on their own.

## AWS access evaluation

`analysis/iam_eval.py` answers whether a principal can perform an action on a resource, in the documented order: explicit deny, service control policies, resource policy, identity policy limited by the permissions boundary. It covers wildcards, `NotAction`, `NotResource`, `NotPrincipal`, policy variables, cross-account rules, and services that need agreement on both sides, such as `sts:AssumeRole`.

There are four answers, ordered from least to most access: explicit deny, implicit deny, conditional, allowed. A static analyser does not have the request, so a condition on a key it cannot see is unknown. An Allow with an unknown condition becomes *conditional*; a Deny with one is not trusted to protect and is noted. Both choices err towards reporting access.

The evaluator supports service control policies, but the collector does not fetch them, so results for an account in an organisation can overstate access.

**Access matrix.** For each user, role and data store, representative actions are evaluated: `s3:GetObject`, `s3:PutObject` and `s3:PutBucketPolicy` for a bucket, for example. For databases the read action is `rds:CreateDBSnapshot`, because a shared snapshot is a copy of the data without a password.

**Escalation.** `policies/aws_escalation.yaml` lists 21 known techniques as data. Each becomes edges of the form "A can act as B", and a breadth-first search finds the shortest chain to an administrator. Indirect routes, such as editing a function whose role may assume an administrator role, need no special handling.

## Graph

`graph/store.py` defines a small interface, `GraphStore`. The one implementation keeps nodes and edges in SQLite and answers traversals from an in-memory adjacency index. A graph server could sit behind the same interface, but none has been written.

An edge carries the likelihood that an attacker holding one end gets the other. Likelihood 0 marks structure, such as membership of a VPC, that is drawn but is not an attack step.

| Step | Likelihood |
|---|---|
| Read public data; assume a role open to anyone; read data the identity may read | 1.0 |
| Use a role through IMDSv1; act as another identity | 0.9 |
| Reach an open admin port; use the identity of a function, VM or service account | 0.8 |
| Reach an open database port; invoke a public function | 0.7 |
| Use a role through IMDSv2 | 0.6 |
| Reach another open port | 0.5 |
| Any access that depends on an unresolved condition | 0.4 |
| Sign in as a user without MFA | 0.3 |

**These numbers are judgement, not measurement.** They order findings against each other. They are not probabilities of a breach.

## Attack paths

```
path score = 100 x sensitivity(target) x product of likelihood(step)
```

Maximising a product of likelihoods is the same as minimising the sum of their negative logarithms, so Dijkstra's algorithm finds the likeliest chain from each entry point to each sensitive store. Only the best chain per pair is kept. Paths scoring under 5 or longer than 8 steps are dropped. The limits for critical, high and medium are 70, 40 and 20.

The hop limit is applied to the likeliest route to a node. If that route is already 8 steps long, a shorter but less likely route through the same node is not tried.

Worked example from the demo, after the public bucket is fixed: internet to `notebook-1` over open SSH (0.8), its service account (0.8), read access (1.0), and a store with sensitivity 0.9 give 100 x 0.9 x 0.8 x 0.8 = 57.6.

**Sensitivity** comes from a classification tag, then a hint in the name, then a default for the type, and the reason is shown beside it. CloudShield never opens objects or rows, so an untagged store can be misjudged.

**Choke points** are the steps whose removal breaks the most path score, which is a better order of work than the list of paths.

## Security score

```
score = 100 x pass rate x (1 - 0.3 x worst path / 100)
```

The pass rate weights checks by severity: critical 10, high 5, medium 2, low 1. The second factor exists because a high pass rate means little if the one failure leads straight to customer data. Property tests check with random input that fixing a check or closing a path never lowers the score.

An accepted risk (an exception) is taken out of the pass rate while it is valid. It does not remove the attack path: accepting a risk does not close the route. An exception always has a reason, an author and an end date, and the finding counts again once it ends.

## Previewing a plan

`plan.py` answers "what if these findings were fixed?" It takes the demo inventory, applies the change that belongs to each finding (`demo.FIXES`), runs the complete analysis in memory and compares the two states: score, findings, attack paths. Nothing is stored, and there is no second, simplified model that could disagree with the next scan. `tests/test_plan.py` checks that the preview and the scan after applying give the same result. The suggestions for a next fix are found the same way, one engine run per candidate.

Only the demo can be previewed. For a finding in a real account the server answers 409 with the reason.

## Terraform scanner

`scanner/` reads HCL without running Terraform, so it needs no providers, state or credentials. It resolves variables and defaults, locals, `count`, `for_each`, dynamic blocks, local modules, a set of pure functions and `aws_iam_policy_document`. Anything not computable is an unknown, and references between resources are kept, which is how a separate `aws_s3_bucket_public_access_block` finds its bucket.

`file()` and similar functions are deliberately missing. The scanner also runs on code uploaded to the web interface, which must not be able to read files from the server. Uploads are written to a temporary directory with checked names and scanned with a time limit.

Findings point at the argument that decided the result, or at the block if the argument is missing. SARIF output carries stable fingerprints, so moving a block does not reopen an alert. Exit codes are 0 for clean, 1 for findings at or above the chosen severity, and 2 for an error, so a broken scan cannot pass as a clean one.

## Read-only, enforced twice

The documented roles grant reads only. In addition, each SDK has a guard at its transport boundary that refuses everything not known to be a read before it is sent. `tests/test_readonly.py` runs complete collections and compares the calls seen, the allow-list and the documented AWS policy. Remediation is text; there is no code path that applies it. "Apply this fix" exists only for the invented demo inventory.

## Server

- FastAPI in one process, SQLite in WAL mode, one connection per thread, numbered migrations.
- Passwords are hashed with argon2id. Session tokens are random and only their hash is stored. The cookie is HttpOnly and SameSite.
- Requests that change something need a custom header, which a cross-site form cannot send.
- Roles are checked on the server: viewers read, analysts scan and manage exceptions, administrators manage users and accounts. Significant actions go to an audit log.
- SentinelX forwarding, when configured, writes events to an outbox table and removes them after a 2xx answer. Delivery is at least once.

## Interfaces

**App.** React and TypeScript without a component library, router or chart library. The address holds page, filters, selection and view; `localStorage` holds theme, density, the plan and saved views.

`src/iso/layout.ts` computes the model: a terrace for each layer, a plot for each cloud, neighbours sorted by the average position of what they are linked to, and lines that run beside the tiles and never through them. It knows nothing about drawing. `src/iso/model.tsx` draws it as SVG, and the site builds a 3D scene from the same coordinates. The plan view places nodes in columns by layer with the barycentre heuristic.

The server sends a strict content security policy: no inline scripts, no foreign hosts. The theme is set by a small file, `public/theme.js`, before the first paint.

**Site.** A static Next.js export in `site/`. It imports the layout, the severity marks, the rule display and the colours from `frontend/src`. What it shows is recorded by `site/scripts/data.py` from the engine and the Terraform scanner. See [DESIGN.md](DESIGN.md).

Severity is always shown as shape, colour and word.
