# CloudShield

Finds the misconfigurations in AWS, Azure and Google Cloud that together open a way to your data, and stops the same mistakes in Terraform before they are deployed.

![The public site: a white model of three clouds with 18 red lines from the internet to blue data stores](docs/images/site.png)

*The public site. The model is the demo company as the engine sees it.*

A cloud account usually fails dozens of checks, and a flat list of them does not say which matter. CloudShield builds a graph of the account (network, compute, identities, data) and looks for complete routes from the internet to something sensitive. An open port on an empty test machine and an open port on a machine whose role can read customer documents are the same finding in a checklist. Here they are far apart.

Parts that were interesting to build:

- **IAM evaluation** with explicit deny, wildcards, `NotAction`, permissions boundaries, resource policies and conditions. Where a condition cannot be decided from configuration, the answer is "conditional" instead of a guess.
- **One policy pack, two engines.** 65 checks are written as data. Python runs them against live inventory and a Go binary runs them against Terraform. Shared test vectors keep the two in agreement.
- **Three-valued logic.** A permission the scanner lacks gives "unknown". It never becomes a pass and never closes a finding.
- **Read-only by construction.** A guard in each SDK's transport refuses anything that is not a known read, and a test compares the calls made with the documented AWS role.

**Status.** This is a portfolio project. It has never been run against a real cloud account: AWS collection is tested with [moto](https://github.com/getmoto/moto), Azure and Google Cloud with hand-written responses fed through the official SDKs. The app starts with a fictional company, Halden Freight, so everything can be tried without an account.

## Quick start

You need Python 3.12, Go 1.27, Node 26 and `make`.

```sh
make setup   # virtual environment, Terraform scanner, frontend
make run     # http://127.0.0.1:7500
```

The first start prints a password for the user `admin`. From a fresh clone it took about ten seconds to appear. Then:

1. On the overview, choose **Look at it**. The finding "S3 bucket is readable or listable by anyone" opens, with the reason, the evidence and the fix.
2. Choose **Add to the plan** and open **Remediation**. It shows the result before anything changes. **Apply to the demo** then changes the invented inventory only.
3. Press **Run scan**. The finding resolves and the score rises from 58.2 to 67.3.

## What it does

| Area | Details |
|---|---|
| Inventory | Resources from three clouds in one schema, with every configuration change kept |
| Checks | 65 (36 AWS, 13 Azure, 16 Google Cloud), each with severity, rationale, CLI and Terraform fix, and a passing and failing example. 47 carry a CIS control number; the rest are marked "not mapped". |
| Storage | Decides whether a bucket is public from ACL, policy, ownership and both levels of public access block together. Also encryption, versioning and logging. |
| Identities (AWS) | Who can read, write or administer which data store; 21 privilege escalation techniques and the chains they form; a form to ask "can this role do that?" |
| Attack paths | The likeliest route from each internet entry point to each sensitive store, and the single steps that break the most routes |
| Resource graph | The account as a model, a plan or a list, with zoom, groups and filters, usable with mouse or keyboard |
| Remediation | Collect fixes in a plan and see the new score, findings and paths before applying it (demo only), with a runbook of commands |
| Changes | What differs between any two scans |
| Score | Trend over time |
| Terraform | HCL and plan JSON, findings with file and line, SARIF, exit codes for CI, inline exceptions with an end date |
| Exceptions | Accepted risks with a reason, an author and an expiry date |
| Reports | HTML, PDF and CSV |
| Access | Viewer, analyst and administrator roles, audit log |
| Forwarding | Optional delivery of new and resolved findings to a SentinelX server. Off by default. The tests use a fake receiver; it was also run once against a real SentinelX. |

Fixes are shown and never executed. Only the invented demo inventory can be changed from the app.

| | |
|---|---|
| ![Overview: a security score of 58.2, down 9.6 after a bucket became public](docs/images/overview.png) | ![A plan with three fixes: score 68.5, 5 of 18 paths left](docs/images/remediation.png) |
| ![Resource graph with attack steps in red](docs/images/graph.png) | ![A finding with its attack paths and fix](docs/images/finding.png) |
| ![Attack paths and where to cut them](docs/images/paths.png) | ![Terraform check with marked lines](docs/images/terraform.png) |
| ![Which identity can reach which data](docs/images/identities.png) | ![Resource graph in the dark theme](docs/images/dark-graph.png) |

## Architecture

```mermaid
flowchart LR
    subgraph clouds[Cloud APIs, read-only]
        AWS
        Azure
        GCP[Google Cloud]
    end
    demo[Demo inventory]
    clouds -->|guarded SDK calls| collect[Collectors]
    demo --> scan
    collect --> scan[Scan engine]
    pack[(Policy pack<br/>YAML)] --> scan
    pack --> cli[cloudshield-iac<br/>Go]
    scan --> iam[IAM evaluator]
    scan --> graph[Graph and<br/>attack paths]
    iam --> graph
    scan --> db[(SQLite)]
    graph --> db
    db --> api[FastAPI]
    api --> ui[React app]
    api -->|uploaded code| cli
    ci[CI job] --> cli
    api -.->|optional| sx[SentinelX]
```

One Python process serves the API and the built frontend, with one SQLite file for state. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) covers the engine, the scoring formulas and the likelihood behind each attack step. [docs/DESIGN.md](docs/DESIGN.md) explains the two interfaces.

## Checking Terraform in CI

```console
$ bin/cloudshield-iac scan demo/terraform/insecure
demo/terraform/insecure/main.tf:33: CRITICAL CS-AWS-S3-001 S3 bucket is readable or listable by anyone
    aws_s3_bucket.customer_documents
    fix: Turn on all four public access block settings, then remove the public ACL grant or policy statement.
demo/terraform/insecure/main.tf:49: HIGH CS-AWS-EC2-001 Security group opens SSH or RDP to the internet
    aws_security_group.tracking
    fix: Remove the rule. Use Session Manager, or restrict the source to your VPN range.
...
```

The command exits with 1 because there are findings of medium severity or above (`--fail-on` changes the limit). A clean scan exits with 0 and an error with 2.

```console
$ bin/cloudshield-iac scan demo/terraform/fixed
demo/terraform/fixed/main.tf:13: suppressed CS-AWS-S3-006 aws_s3_bucket.logs (the log bucket cannot log to itself)

16 resources in 1 files, 24 checks: 23 passed, 0 failed (0 critical, 0 high, 0 medium, 0 low), 1 suppressed, 0 could not be decided before apply
```

`--format sarif --output results.sarif` writes a file for code scanning tools. `terraform show -json` output is accepted as well.

## API

The web app uses the same API, described in OpenAPI form at `/api/openapi.json`. For example, asking whether a role can read a file:

```sh
curl -s -c jar -H 'X-CloudShield: 1' -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"YOUR PASSWORD"}' http://127.0.0.1:7500/api/v1/auth/login
curl -s -b jar -H 'X-CloudShield: 1' -H 'Content-Type: application/json' \
  -d '{"principal":"arn:aws:iam::111122223333:role/tracking-web","action":"s3:GetObject",
       "resource":"arn:aws:s3:::halden-customer-documents/id.pdf"}' \
  http://127.0.0.1:7500/api/v1/iam/evaluate
```

```json
{"decision":"allowed",
 "reasons":[{"policy":"tracking-web/data","sid":"statement-1","effect":"Allow","Action":["s3:getobject"],
             "Resource":["arn:aws:s3:::halden-customer-documents/*","arn:aws:s3:::halden-shipment-labels/*"],"scope":"all"},
            {"policy":"resource policy","sid":"PublicRead","effect":"Allow","Action":["s3:getobject"],
             "Resource":["arn:aws:s3:::halden-customer-documents/*"],"scope":"all"}],
 "notes":[],"resource_in_inventory":true}
```

## Connecting a real account

Off by default, so CloudShield does not look for credentials on your machine. The least-privilege roles and the steps are in [docs/permissions](docs/permissions/README.md). Try it on a test account first, since nobody has done this yet.

## Deployment

[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) covers settings, TLS, backup and restore, upgrades, and what to do before real use. The container was built and run on linux/arm64 (health check, sign-in required, demo scan, restart, clean stop) and has not been tried on linux/amd64.

## Design decisions

- **SQLite instead of a server database.** One file is easy to run and back up, and a scan fits in one transaction. The cost is a single process.
- **An embedded graph behind an interface.** The graphs here fit in memory. Another graph store could implement the same six methods, but none has been written.
- **Go for the Terraform scanner.** A CI job should download one binary, not install a Python environment. The price is a second implementation of the policy language, which the shared vectors make safe.
- **A static HCL reader instead of requiring a plan.** It works on a pull request without credentials. Values known only after apply are reported as undecided.
- **Judged likelihoods, stated openly.** There is no data here to calibrate them, so they are a documented table, not a hidden model.
- **An accepted risk does not close an attack path.** Signing off a risk does not stop anybody from using it.

## Tests and measurements

Measured on 30 December 2026 on a MacBook with an Apple M5 and 16 GB, macOS 26.6, Python 3.12.16, Go 1.27.5.

```sh
make test    # ruff, tsc, pytest, go vet, go test -race
make check   # app and site in a real browser, on fresh demo data
```

- 514 Python tests pass. They include property tests for the logic and the score, every policy example, and end-to-end tests that start the real server: scan, public bucket flagged, fix shown, fixed configuration, rescan resolves it and the score rises. Others stop the server in the middle of a scan, restart it on the same data, and run a full collection against a moto server.
- A scripted browser opens 30 views of the app at 11 sizes in both themes, applies the axe rules for WCAG 2.2 AA and carries out 14 tasks. It finds no problems. The site has the same kind of check.
- The site scores 95 to 100 for performance in Lighthouse on a simulated phone, 95 to 98 when the graphics driver has not seen its shaders before, and 100 in the other three categories. While scrolling, 95 percent of frames take 16.8 ms or less, on this MacBook and at phone size.
- The Go tests pass with the race detector. They run the same policy examples, and check that the Terraform fix of each check passes that check.

**Scan time** (`make bench`), for 10,000 synthetic AWS resources, 23,900 checks and a graph of 17,888 edges:

| | Three consecutive runs |
|---|---|
| First scan | 1.29 s, 1.27 s, 1.28 s |
| Rescan, median of 5 | 1.17 s, 1.18 s, 1.19 s |

This covers analysis and storage only, not the time cloud APIs take to answer, which would dominate a real scan. Nothing else heavy was running. On a heavily loaded machine, an earlier first scan took 15.1 s and the median rescan 4.1 s. Most of the analysis time goes to the access matrix, which grows with identities times data stores.

## Project layout

```
backend/cloudshield/   collectors, analysis, graph, risk, API
policies/              checks and escalation techniques as YAML, shared test vectors
scanner/               Terraform scanner in Go
frontend/              the app: React and TypeScript
site/                  the public site: Next.js static export, three.js
demo/terraform/        an insecure example and its fixed version
tests/                 Python tests, including end to end
docs/                  architecture, design, deployment, permissions
```

## The public site

A static export that needs no server. It uses the layout, colours and model of the app, so install both:

```sh
(cd frontend && npm ci) && cd site && npm ci
npm run dev        # http://127.0.0.1:7503
npm run build      # static files in site/out
```

`make site-data` records the model and all numbers again from the engine. The site is not published anywhere yet.

## Limitations

**Not verified against reality**

- No real AWS, Azure or Google Cloud account was ever scanned. Azure and Google responses in the tests were written by hand from the API documentation, and so was the Terraform plan file. The Azure and Google roles have not been tried.
- The CI workflow has never run. The container ran on linux/arm64 with an earlier version of the interface and has not been rebuilt since.
- The interfaces were checked in Chromium only, and not with a screen reader.

**Analysis**

- Service control policies are not collected, so access in an AWS organisation can be overstated. KMS key policies are not considered when judging access to encrypted data.
- The access matrix and escalation analysis cover AWS. Azure and Google Cloud identities are simplified: role assignments and project roles feed the attack paths, without evaluating individual permissions.
- Likelihoods and sensitivity are judgement. Sensitivity comes from tags and names, since CloudShield never opens data.
- Attack paths are limited to 8 steps, and a longer but likelier route can hide a shorter one through the same resource.
- A resource that appears in two connected accounts with the same ID is not told apart in the graph.

**Terraform**

- `.tf.json` files and remote modules are not read.
- A bucket without a public access block in the code is reported, although AWS now turns the block on for new buckets.

**Operation**

- One process, local accounts, no single sign-on or second factor. TLS needs a proxy.

## Roadmap

- A first scan of a real test account in each cloud, and corrections from what it shows
- Service control policies and KMS key policies in the access evaluation
- Permission-level evaluation for Azure and Google Cloud
- Tests in Firefox and Safari, and with a screen reader

## Licence

[MIT](LICENSE), Nishant Panchal
