# Part 2 — `aws-audit`: daily AWS security posture check

Checks every configured AWS account for:

| check id | what |
|---|---|
| `s3_public_read` | S3 buckets readable by everyone. Combines **account-level and bucket-level Block Public Access** (most restrictive wins), then checks ACL grants to `AllUsers`/`AuthenticatedUsers` (unless `IgnorePublicAcls`) and the bucket policy (unless `RestrictPublicBuckets`). Policy public-ness is asked of AWS via `GetBucketPolicyStatus` (Access Analyzer semantics), but because `IsPublic` covers *any* anonymous grant (e.g. upload-only), the policy's actions are then inspected and a finding requires an effective read action (`s3:GetObject`, `s3:GetObjectVersion`, `s3:ListBucket`, matched with IAM wildcard semantics — `s3:Get*`, `s3:GetObject*`, `*`). If the API is unavailable, a local parser decides: `Principal: *` read statements are public unless a Condition provably narrows the caller — key *and* value are evaluated using S3's own rules — `aws:SecureTransport`, `NotIpAddress`, `*` values, and `aws:SourceIp` ranges broader than /8 (IPv4) or /32 (IPv6, non-RFC1918) do not count as restrictions; `NotAction` and principal arrays containing `*` are handled |
| `iam_user_no_mfa` | IAM users with no MFA device (flags console users and API-only users; the latter carry a note) |
| `ebs_unencrypted` | EBS volumes with `Encrypted: false`, per region |
| `sg_open_ingress` | Security groups with any inbound rule from `0.0.0.0/0` or `::/0` |

Each run appends to a SQLite history, writes a JSON report, distinguishes **PASS / FAIL / EXCEPTED / ERROR** (plus **ACCOUNT_ERROR** for accounts it could not reach at all), applies time-limited exceptions from a YAML file, iterates over any number of accounts, and by default scans **every enabled region** of each account (the regions actually scanned are recorded in the report).

## Run it

Requires Python ≥ 3.10. Uses [`uv`](https://docs.astral.sh/uv/) below, but `python -m venv` + `pip` works identically.

```bash
cd part2
uv venv .venv && uv pip install -e ".[mock,dev]"      # boto3, pyyaml, moto[server], pytest
source .venv/bin/activate
```

### Against the local mock (no AWS account needed)

[moto](https://github.com/getmoto/moto) is a free, pip-installable fake AWS. Port 5000 is taken by AirPlay on macOS, so use 5555.

```bash
export AWS_ACCESS_KEY_ID=testing AWS_SECRET_ACCESS_KEY=testing AWS_DEFAULT_REGION=us-east-1
moto_server -p 5555 &
python seed_moto.py --update-exceptions exceptions.yaml       # creates good + bad resources; points the SG exception at the seeded 'public-web' group
aws-audit run --endpoint-url http://localhost:5555 --regions us-east-1 eu-west-1 --output run1.json
aws-audit run --endpoint-url http://localhost:5555 --regions us-east-1 eu-west-1 --output run2.json   # second run -> history
aws-audit history                                   # recent runs with summaries
aws-audit history --check sg_open_ingress           # status timeline for one check
aws-audit history --account-name legacy             # reachability / regions timeline for one configured account
```

### Against real AWS

Read-only permissions needed: `s3:ListAllMyBuckets`, `s3:GetBucketAcl`, `s3:GetBucketPolicy`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketPolicyStatus`, `s3:GetAccountPublicAccessBlock`, `ec2:DescribeRegions`, `iam:ListUsers`, `iam:ListMFADevices`, `iam:GetLoginProfile`, `ec2:DescribeVolumes`, `ec2:DescribeSecurityGroups`, `sts:GetCallerIdentity` (the AWS-managed `SecurityAudit` policy covers all of them).

```bash
aws-audit run                                       # ambient credentials, single account, all enabled regions
cp accounts.example.yaml accounts.yaml              # multiple accounts via profiles / assumed roles
aws-audit run --accounts accounts.yaml --regions us-east-1 eu-west-1 --output today.json
```

Exit codes: `0` clean, `1` at least one FAIL, `2` ERROR or unreachable account (and no FAIL). Suitable for a cron / EventBridge → Fargate / GitHub Actions schedule; `history.db` is the thing to persist between runs (or swap `store.py` for Postgres).

### Tests

```bash
pytest -q     # 27 tests: S3 policy/BPA classification, EBS/SG/IAM detection, status derivation, exception expiry/scoping,
              # AccessDenied -> ERROR, no-crash on bugs, history persistence incl. unreachable accounts
```

## Design notes

- **Statuses.** `ERROR` is separate from pass/fail: a check that hits `AccessDenied`, throttling, or a bug in the check code records the error and the run continues. A check that scanned nothing *and* had errors is `ERROR`, never `PASS` — a broken collector must not look like compliance. An account that can't be authenticated (or whose regions can't be listed) is reported at account level, counted as `ACCOUNT_ERROR` in the run summary, persisted in the `account_results` table, and the other accounts still run.
- **Regions.** Regional checks (EBS, SGs) default to every region returned by `ec2:DescribeRegions` for the account, so a clean report can't hide resources in a region nobody configured. Override with `--regions` or per-account `regions:` in `accounts.yaml`; the report records what was actually scanned.
- **History.** `runs`, `account_results`, `check_results`, `findings` tables in SQLite, append-only. `first_seen(check, resource)` answers "how long has this been red".
- **Exceptions** (`exceptions.yaml`): `check` + `resource` glob + optional `account`, and a mandatory `reason`, `approved_by`, `expires`. A valid one turns the finding `EXCEPTED` (the report still shows it, with approver and expiry). An expired one stops applying: the finding goes back to `FAIL` with a `"exception expired …; needs re-approval"` note, so exceptions can't quietly become permanent.
- **Accounts.** `accounts.yaml` lists any number of accounts by profile or assumable role, with per-account regions; without it the ambient credentials are one account. Account id always comes from `sts:GetCallerIdentity`, never from config.

## Sample output

`sample_output/` contains three consecutive runs against the seeded mock plus the resulting `history.db`:

- `run1.json` — everything failing: 3 public buckets found (ACL, plain policy, and a `Principal: *` policy conditioned only on `aws:SecureTransport`), while the VPC-endpoint-restricted and Block-Public-Access-protected buckets are correctly not flagged; one SG excepted; `ci-bot` MFA exception already expired.
- `run2.json` — after deleting the `wide-open` security group: `sg_open_ingress` findings drop 3 → 2 (history shows it).
- `run3_multi_account.json` — two accounts configured, regions auto-discovered, one account with a missing profile: reported as an account-level error, `ACCOUNT_ERROR: 1` in the summary, run completes. (moto lists every AWS partition's regions here; real AWS returns only the account's enabled regions.)

## Note

**Straightforward:** the four checks themselves — boto3 makes each one 20–40 lines — and moto as a no-signup mock covered everything I needed (ACLs, bucket policies, Public Access Block, virtual MFA, multi-region EC2).

**Real digging:** what "publicly readable" actually means for S3 — ACL grants, policy `Principal: *` where a Condition only sometimes matters (`aws:SecureTransport` doesn't stop anonymous reads; `aws:SourceVpce` does), and account-level *and* bucket-level Block Public Access combining, which is why the check now asks AWS's own `GetBucketPolicyStatus` first and only falls back to parsing; deciding that IAM users with only API keys still count as "no MFA" but need a note; and getting the status derivation right so that partial errors don't look like passes. Also, the moto 403s turned out to be macOS AirPlay squatting on port 5000.

**If this paged someone on every failure, daily:** by day 7 the on-call has received ~7 × (number of findings) pages for the same unencrypted volumes and the same public bucket, nothing has changed, and every page is being swiped away — including the new one that matters. Prevent it by: paging on **state transitions**, not state (new finding, or a finding that reappears after being fixed); one deduplicated alert per (check, account), not per resource per day; an owner and an SLA per finding, with a weekly aging digest instead of daily repeats; the exceptions file for accepted risk so known items leave the alert stream while staying in the report; and treating `ERROR` as "fix the scanner" alerts routed to the platform team, never to the on-call.
