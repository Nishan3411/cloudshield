# Design

Two interfaces share one identity: the public site in `site/` and the app in `frontend/`. This page records what they are for and the decisions behind them.

## Who it is for

- **Cloud engineer.** Has an hour for security this week. Must know which three of 55 findings are worth it, and what each fix changes.
- **Security lead.** Answers "are we exposed, and how?" and needs the evidence behind the answer.
- **Developer.** Writes Terraform and wants the mistake named with file and line before the review.
- **Visitor of the site.** Has never seen an attack path. Should understand one after a minute of scrolling, then find the best three fixes.

## The idea

*A cloud account is a building, and this is the architect's white model of it.* The internet is the street at the top. Below it, one step lower each time, lie the network, the machines, the identities, the data, and the keys and logs. Each cloud is a plot that runs down all the terraces.

The model carries the meaning, so only two things on it have a colour: **blue is data, red is an open way to it.** A closed way turns into a dashed blue line. The dark theme is the blueprint of the same building.

The logo is a shield built as a solid: a roof and two walls that meet in a point.

## Tokens

Colours are defined once, in `frontend/src/styles/vars.css`, and the site imports that file.

| Role | Light | Dark |
|---|---|---|
| Page | `#F4F8FC` | `#0A1730` |
| Surface | `#FFFFFF` | `#0E1E3D` |
| Text, second text | `#0C1B30` `#465972` | `#EAF2FC` `#A9BDD7` |
| Action, data | `#1465ED` | `#1F6BEF` |
| Open way, critical | `#D83C4D` | `#F4616F` |
| High | `#D78A16` | `#EFA63A` |
| Passed | `#00A6B8` | `#2CC4D4` |

- **Severity** has a shape, a colour and a word: diamond, triangle, square, ring.
- **Type:** Plus Jakarta Sans for headings, Inter for text, IBM Plex Mono for code, settings and IDs. Numbers are tabular.
- **Shape:** corners of 4 px. Sections are divided by lines and space, not by cards.
- **Motion:** 140 ms for controls, 260 ms for panels. The site's camera follows the scroll position and never captures it. Reduced motion shows stills.

## Site

| Page | Content |
|---|---|
| `/` | Eight views of one model, "Which three?" with 256 worked-out results, two findings of the same severity side by side, Terraform, three answers, limits |
| `/checks` | All 65 checks with rule, reason and fix, searchable |
| `/docs` | Start, first fix, score, attack paths, Terraform, own checks, a real account, settings |

The model on the site is the demo company, not an illustration. `site/scripts/data.py` records the graph, the paths and all 256 results from the engine, and the 3D scene (`site/scene/`) takes the position of every building and line from the layout module of the app. There are no model files. The scene loads after the text, pauses when hidden, and lowers its resolution if frames take too long. Without WebGL a still image takes its place.

![The site, at the step that shows all attack paths](images/site.png)

**"Best three" needs a definition.** The highest score, the most ways closed and the closing of the worst way each favour a different trio. The page calls best the trio that closes the most ways with the worst one among them, and says what the other two leave open.

## App

| Group | Pages |
|---|---|
| Posture | Overview, Findings, Remediation, Compliance |
| Estate | Resource graph, Inventory, Attack paths, Identities, Storage, Cloud accounts |
| Prevention | Terraform check, Policies |
| Record | Changes, Reports, Integrations, Settings |

**One inspector for everything.** A finding, a resource, a path or a check opens on the right, on every page. Names inside it open the next thing, and Back returns. The page behind keeps its filters, its zoom and its position, so moving between graph, inventory and detail loses nothing. The address contains the state and can be shared.

**Three views of the same graph.** The model gives the overview, the plan shows every relation, and the list is a plain table. A selection survives the change of view. All three work with the keyboard.

![The resource graph](images/graph.png)

**Know the effect before the work.** Findings are collected in a plan. Remediation runs the scan engine on the changed inventory and shows score, findings and paths before and after. This is exact in the demo and refused for real accounts, because CloudShield cannot know how somebody will change a resource. What a real account gets is the runbook.

![A plan with three fixes](images/remediation.png)

**A finding closes only when a scan sees it closed.** After applying a fix, the app says that a scan is missing instead of showing success.

**Unknown is visible.** A check that could not read its setting counts neither as passed nor as failed, and it closes no finding.

**First visit.** A banner on the overview leads through one complete task: look at the open bucket, apply the fix, scan again. It can be closed.

## Narrow screens

Below 1180 px the inspector lies over the page. Below 900 px the navigation moves into a drawer, tables drop columns that the detail view repeats, and the model keeps only the names that matter on the current page. On the site, the text moves below the model and the numbers of "Which three?" stay in view while choosing.

## Checks

`npm run check:browser` in `frontend/` opens 30 views at 11 sizes in both themes, applies the WCAG 2.2 AA rules of axe and carries out 14 tasks. `npm run check` in `site/` does the same for its three pages. Neither replaces a test with a screen reader, which has not been done.
