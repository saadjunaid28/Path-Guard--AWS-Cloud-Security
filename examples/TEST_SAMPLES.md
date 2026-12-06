# PathGuard test samples

PathGuard already includes vulnerable, fixed, and comparison samples. They are small Terraform **plan JSON fixtures** for repeatable testing; they do not create AWS resources. The TerraGoat plan you generated is a separate, larger offline plan from Terraform source.

## Included samples

| File | Purpose | Expected behavior |
|---|---|---|
| `base-plan.json` | Baseline containing only the private customer-data S3 bucket. | No entry-to-data route. |
| `pr-plan.json` | Vulnerable change: public EC2 web workload → IAM role → S3 object-read permission → customer-data bucket. | One critical modeled path. |
| `fixed-plan.json` | Comparison plan with the workload no longer modeled as public and ingress restricted to a private CIDR. | No new path versus the vulnerable plan. |
| `public-s3-plan.json` | Separate case where the customer-data bucket has a `public-read` ACL. | Direct Internet → S3 exposure; useful for the optional LocalStack replay. |
| `base-public-db-plan.json` + `pr-public-db-plan.json` | New database scenario: the base database is private; the PR makes PostgreSQL publicly accessible and opens port 5432 to the internet. | One critical direct Internet → RDS path in the PR plan. |

## Run the vulnerable and fixed comparison

Open PowerShell in the PathGuard project folder and run:

```powershell
python -m pathguard.cli --base examples/base-plan.json --plan examples/pr-plan.json --fail-on never
python -m pathguard.cli --base examples/pr-plan.json --plan examples/fixed-plan.json --fail-on never
```

The first command should report the path `internet → aws_instance.web → aws_iam_role.web → aws_s3_bucket.customer_data`. The second should report zero **new** paths because the example fixes remove the public reachability modeled in the PR plan.

## Run the direct-public-S3 sample

```powershell
python -m pathguard.cli --base examples/base-plan.json --plan examples/public-s3-plan.json --fail-on never
```

This sample represents direct public bucket access. To try the optional LocalStack check, follow the LocalStack instructions in the project README; LocalStack is optional and only verifies this direct S3 case.

## Try the samples in the GUI

Start the app from the project folder:

```powershell
streamlit run app.py
```

Use **Try the included vulnerable demo** for the bundled EC2-to-S3 example. To inspect another fixture, upload its JSON as the proposed plan. For a single-plan inspection, disable base-plan comparison.

## TerraGoat sample

`Test/terragoat-plan.json` is the offline plan JSON generated from the downloaded TerraGoat Terraform source. The current PathGuard model reports six candidate EC2 → IAM role → S3 paths for that plan. It uses placeholder values and does not prove live AWS exposure or exploitability. See `TERRAGOAT_TESTING.md` for how that sample was generated and how to interpret it.

## Run the public-database comparison

```powershell
python -m pathguard.cli --base examples/base-public-db-plan.json --plan examples/pr-public-db-plan.json --fail-on never
```

Expected path: `internet → aws_db_instance.customer`. It is reported when the RDS instance is marked publicly accessible and its attached security group permits PostgreSQL traffic from `0.0.0.0/0`. This is a synthetic plan fixture; it does not create or contact an AWS database.
