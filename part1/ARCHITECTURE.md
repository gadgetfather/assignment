# Part 1 — Replacing Sprinto with open source

*Research done 25 Aug 2026; versions and activity dates were checked on that day.*

## 1. Starting from first principles

**What is ISO 27001?** A standard for how a company manages sensitive information. It's a list of controls ("access is reviewed regularly", "laptops are encrypted", "staff are trained") and an auditor comes once a year to check you actually do them — not just that you say you do.

**What does Sprinto do?** It connects to the systems we already own (AWS, Google Workspace, GitHub, laptops) with read-only credentials, pulls their configuration on a schedule, and turns it into "control X is passing / failing, here is the proof, here is when". It also tracks policies, training, and access reviews. When the auditor knocks, all the evidence is in one place.

**Since we own all those systems, what can't we easily do ourselves?** Reading the config is easy — every system has an API. What Sprinto really sells is the *glue*:

1. Turning raw API answers into per-control pass/fail that maps to ISO clauses.
2. Keeping a **timestamped history** so we can prove a control held for the whole year, not just today.
3. Managing what happens when something fails: owner, deadline, exceptions.
4. Presenting it all to an auditor in a form they accept.

That glue is what we have to build. Everything else — the checks, the LMS, the document store — exists as open source.

## 2. The six jobs Sprinto does (plus one)

| Job | Example |
|---|---|
| Compliance / GRC system of record | ISO 27001 controls, which apply to us, current status |
| Evidence management | "Here is proof MFA was on / access was reviewed" — with a timestamp |
| Policy management | Versions, review, approval, staff acknowledgement |
| Training | Assign security training, prove completion |
| Access reviews | Periodically confirm Alice still needs GitHub / AWS access |
| Technical checks | Check AWS, GitHub, Workspace, laptops automatically |
| (+) Remediation | Tell someone what to fix and track that it got fixed |

## 3. Criteria for anything we adopt instead of building

1. **Actively maintained** — a release in the last few months, not a dead repo.
2. **Self-hostable** without mandatory SaaS dependencies (the whole point is to stop depending on a vendor).
3. **API-first / can export its data** — we need to push evidence in and pull it out.
4. **Knows ISO 27001** (has the control set) or is neutral infrastructure.
5. **Replaceable later** — data in Postgres/S3 in formats we own, so swapping a component isn't a migration project.

Licensing: this is for internal use, not resale, so AGPL is fine. I note where that would change.

## 4. Build vs reuse — the principle

Reuse the general-purpose pieces off the shelf. Build (or configure) only the company-specific parts: which controls apply to us, how our systems' outputs map to those controls, who owns what, and the rules for what happens when a check fails.

### What I'd reuse, and what I rejected

| Job | Pick | Why this one | Rejected |
|---|---|---|---|
| GRC system of record | [CISO Assistant](https://github.com/intuitem/ciso-assistant-community) (AGPL, v3.21, Aug 2026) | ISO 27001:2022 built in, plus 120+ other frameworks with cross-mapping (useful when SOC 2 comes), risk register, evidence objects, REST API. Most mature project in this space. Community tier lacks service accounts and campaign features (Pro), so our integration uses a normal user's API token. | [Probo](https://github.com/getprobo/probo) — MIT, very complete, but pre-1.0 with daily releases; too young for a system of record. Eramba — no public source. Comply, GovReady — dead. |
| Technical checks: AWS | [Prowler](https://github.com/prowler-cloud/prowler) (Apache-2.0, v5.39) | 600+ AWS checks, each already tagged with its ISO 27001 / SOC 2 / CIS control. JSON output. | Steampipe (AGPL, no ISO mapping), CloudQuery (compliance packs deprecated, plugins now paid), ScoutSuite (no commits since 2024). |
| Technical checks: laptops | [Fleet](https://github.com/fleetdm/fleet) + osquery (MIT) | Disk encryption, screen lock, OS patch, AV — as SQL policies with pass/fail per device, webhooks. Does everything Sprinto's device agent does. | Wazuh — it's a SIEM, far too heavy. OpenSCAP — no macOS/Windows. |
| Technical checks: code/IaC | [Checkov](https://github.com/bridgecrewio/checkov) + [Trivy](https://github.com/aquasecurity/trivy) in CI | Terraform and container scanning, JSON/SARIF output. | KICS — fewer AWS rules. |
| Training | [Moodle](https://github.com/moodle/moodle) (GPL) | Standard LMS; plays purchased SCORM training content; completion API we can poll. | Open edX — too heavy for ~10 courses. Frappe LMS — no SCORM. |
| Access reviews | Steampipe plugins for snapshots + a small table/UI we build | No lightweight OSS access-review tool exists. Snapshot users per system with SQL; the "reviewer approves/revokes" part is two tables. | midPoint — full identity-governance suite, months of work. |
| Policies | Git + [MkDocs](https://github.com/squidfunk/mkdocs-material) | A PR *is* the approval workflow, a tag *is* the version. Acknowledgement = one table `(user, policy, git_sha, timestamp)`. | Built-in policy modules — weaker audit trail than git. |
| Alerting | [Alertmanager](https://github.com/prometheus/alertmanager) + [GoAlert](https://github.com/target/goalert) | Grouping/dedup, then on-call escalation. | Grafana OnCall OSS — archived March 2026. |
| Storage | S3 Object Lock (compliance mode) + Postgres | Evidence that AWS itself won't let anyone delete, and a normal database for check results. | MinIO — community edition gutted in 2025. |
| Scheduling | EventBridge → Fargate tasks | We're already on AWS; no workflow engine needed for a handful of daily jobs. | Airflow/Temporal — overkill here. |

### What we build (small, Python)

1. **Collectors** — adapters that turn Prowler / Fleet / Moodle / Steampipe / policy output into one row shape: `(run_id, account, control_id, resource, status, evidence_uri, observed_at)`. Each also drops the raw output into the locked S3 bucket.
2. **Control-state service** — the glue from section 1: looks at the history per control, decides status over a time window, applies exceptions, opens/closes tickets, alerts.
3. **Access-review campaign** — tables + a small page for reviewers.
4. **Evidence exporter** — nightly push of status + evidence links into CISO Assistant, which is what the auditor sees.

## 5. Architecture

```mermaid
flowchart LR
  subgraph Sources
    AWS[AWS accounts]
    DEV[Laptops<br/>osquery agents]
    IDP[Google Workspace<br/>GitHub, Slack]
    LMS[Moodle]
    POL[Policy repo<br/>Git + MkDocs]
    CI[CI: Checkov / Trivy]
  end

  SCHED[EventBridge<br/>daily schedule]

  subgraph Collectors["Collectors (built, Python)"]
    PROW[Prowler runner]
    FLEET[Fleet server]
    STEAM[Steampipe<br/>identity snapshots]
    TRAIN[Training + policy<br/>acknowledgement pollers]
    CINORM[CI result normaliser]
  end

  subgraph Built["Small internal pages (built)"]
    UAR[Access-review page]
    ATT[Policy acknowledgement page]
  end

  subgraph Store["State + evidence"]
    PG[(Postgres<br/>check results, control state,<br/>exceptions, reviews)]
    S3[(S3 Object Lock<br/>raw evidence, never deletable)]
  end

  CSS[Control-state service<br/>status over time, exceptions,<br/>owners, deadlines]

  subgraph Outputs
    CISO[CISO Assistant<br/>ISO 27001 mapping, auditor view]
    AM[Alertmanager] --> SLACK[Slack]
    AM --> GOALERT[GoAlert paging]
    GH[GitHub Issues<br/>remediation tickets]
  end

  SCHED --> PROW & STEAM & TRAIN
  AWS --> PROW
  DEV --> FLEET
  IDP --> STEAM
  LMS --> TRAIN
  POL --> ATT
  CI --> CINORM
  STEAM --> UAR
  PROW & FLEET & STEAM & TRAIN & CINORM --> PG
  PROW & FLEET & STEAM & TRAIN & CINORM -->|raw output per run| S3
  UAR & ATT --> PG
  PG --> CSS
  CSS --> PG
  CSS --> AM
  CSS --> GH
  GH -->|closed| CSS
  CSS -->|evidence bundles| S3
  CSS -->|status + evidence links| CISO
```

## 6. "A point-in-time check is not proof for the whole audit period"

Sprinto's green tick is a snapshot. Our design treats compliance as a **time series**:

- **Every run appends, nothing is overwritten.** Raw output for each run lands in S3 Object Lock, so evidence for 14 March can't be edited on 15 March.
- **Status is computed over a window**, not from the latest row: "passed on ≥ 99 % of scheduled runs, no failure lasted longer than its deadline without an approved exception, no gap between runs longer than 2× the schedule".
- **The scanner running is itself a control.** A missed or errored run shows as a gap in the timeline, not as a pass. A broken cron job or expired credential can't silently look like a year of compliance. (This is why Part 2 has a separate `ERROR` status.)
- **The auditor sees a timeline per control** — first failure, ticket, fix, how long it was red — not a badge. That's a stronger story than a green tick and it's what they actually ask for.

## 7. "A check fails and can't be fixed right away"

```mermaid
stateDiagram-v2
  [*] --> Failing : first fail observed
  Failing --> Ticketed : ticket auto-opened, owner + deadline by severity
  Ticketed --> Escalated : deadline missed, notify owner's manager
  Escalated --> Escalated : weekly aging digest
  Ticketed --> Fixed : later run passes
  Escalated --> Fixed : later run passes
  Ticketed --> Excepted : exception approved: risk owner, reason, expiry date
  Escalated --> Excepted : exception approved
  Excepted --> Failing : expiry reached and still failing
  Excepted --> Fixed : later run passes
  Fixed --> [*] : ticket auto-closed
```

What stops it sitting red forever:

1. **One failing control = one ticket = one alert.** Not one per resource per day.
2. **A deadline per severity** (critical 7 days, high 30, medium 90); missing it re-notifies the owner *and* their manager. A weekly digest lists everything aging, longest-red first.
3. **Exceptions are the only sanctioned way to be red without a deadline clock**, and they must have a named approver, a reason, and an **expiry (max 90 days)**. The check keeps running; the report shows "excepted, until date" instead of "fail". (Part 2 implements exactly this.)
4. **Expiry flips it back to failing automatically**, with a fresh deadline. Nobody has to remember.
5. **Exception count and days-past-deadline are themselves reported** to the auditor, so exceptions can't be used to hide things.
6. **A later passing run closes the ticket** with the run ID as evidence.
