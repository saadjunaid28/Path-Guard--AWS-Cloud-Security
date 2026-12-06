# Test PathGuard with your TerraGoat download (Windows)

This guide uses the checkout at:

```text
C:\Users\kk\Desktop\Cloud Security\Cloud Project\Test\terragoat-master
```

## Before you start

- PathGuard reads Terraform **plan JSON**. It does not read `.tf` files directly.
- `terraform plan` previews changes; **do not run `terraform apply`**. TerraGoat is intentionally vulnerable.
- The local test copy was adjusted for current Terraform/AWS-provider syntax, its S3 remote backend was removed, and live AWS data lookups were replaced with placeholders. Its plan is for offline code analysis, not a representation of live AWS resources.
- The graph builder now joins this TerraGoat example's internet route, public subnet, public security-group ingress, EC2, IAM role, and S3 permissions. Other TerraGoat patterns may still be outside PathGuard's model.

## Part A — Prove PathGuard works with its known examples

Open PowerShell and run:

```powershell
$project = 'C:\Users\kk\Desktop\Cloud Security\Cloud Project'
Set-Location $project
python -m pathguard.cli --base examples/base-plan.json --plan examples/pr-plan.json --fail-on never
```

Expected: one critical path similar to:

```text
Internet → EC2 web server → IAM role → customer-data S3 bucket
```

Now compare the vulnerable plan to the fixed plan:

```powershell
python -m pathguard.cli --base examples/pr-plan.json --plan examples/fixed-plan.json --fail-on never
```

Expected: zero new paths. These two commands check the positive and fixed cases without AWS or Terraform.

To try the GUI, from `$project` run `streamlit run app.py`, open the local address it prints, select **Try the included vulnerable demo**, and click **Analyze pull request**.

## Part B — Create a plan from your TerraGoat AWS Terraform

First, check Terraform is available and go to TerraGoat's AWS Terraform folder:

```powershell
$project = 'C:\Users\kk\Desktop\Cloud Security\Cloud Project'
$terra = Join-Path $project 'Test\terragoat-master\terraform\aws'
terraform version
Set-Location $terra
```

The local test copy has no S3 backend. Initialize it with local state:

```powershell
terraform init -reconfigure
```

The provider uses placeholder credentials with credential checks skipped, and the AWS account/AMI lookups were removed for this offline plan. No AWS account is needed. Do not follow TerraGoat's README `apply` instructions for this PathGuard test.

Create and export a plan. This previews Terraform's proposed resources; it does not create them:

```powershell
$plan = Join-Path $project 'Test\terragoat.tfplan'
$json = Join-Path $project 'Test\terragoat-plan.json'
terraform plan -refresh=false -input=false -out=$plan
if ($LASTEXITCODE -ne 0) { throw 'Terraform plan failed; do not apply anything.' }
python -c "import pathlib,subprocess,sys; r=subprocess.run(['terraform','show','-json',sys.argv[1]],check=True,capture_output=True,text=True); pathlib.Path(sys.argv[2]).write_text(r.stdout,encoding='utf-8')" $plan $json
```

If the plan command succeeds, analyze that real plan with PathGuard:

```powershell
Set-Location $project
python -m pathguard.cli --plan $json --format json --output Test\pathguard-terragoat-report.json --fail-on never
```

Open the output report:

```powershell
notepad Test\pathguard-terragoat-report.json
```

In the GUI, upload `Test\terragoat-plan.json` as the pull request plan and turn off **Compare against a base plan** if you do not have a base plan.

## How to interpret the TerraGoat result

- If PathGuard reports a path, inspect its resource names and reasons. Check whether the path is supported by the plan values and the rules listed in the report.
- On the included TerraGoat checkout and generated plan, PathGuard currently finds six paths from `aws_instance.db_app`, through `aws_iam_role.ec2role`, to six S3 buckets. The role policy allows `s3:*`, and the buckets are marked as sensitive assets by default.
- These six paths are static graph findings from an offline Terraform plan. They do not prove that the real AWS resources exist or that an attack was executed.
- Save the report either way. A missed, labeled path is useful evaluation evidence: it shows exactly which modeling capability the project needs next.

## A real base-versus-change test

For a differential test, you need two JSON plan files:

1. A **base plan** made from the original Terraform configuration.
2. A **PR plan** made from a changed copy of that configuration.

Do not overwrite your only TerraGoat copy. Make a second copy, edit a security setting in that copy, generate its plan JSON separately, and run:

```powershell
python -m pathguard.cli --base Test\terragoat-base-plan.json --plan Test\terragoat-pr-plan.json --format markdown --output Test\terragoat-diff.md --fail-on never
```

The report should contain only paths PathGuard sees in the PR plan but not in the base plan. First confirm that PathGuard detects the base path; otherwise it cannot demonstrate that the change removed it.

## What to show your teacher

1. Show the known vulnerable example and its EC2 → IAM role → S3 path.
2. Show the fixed example and the zero-path result.
3. Show that PathGuard reads a plan generated from your TerraGoat checkout.
4. Explain that this test uses an offline plan with placeholder account values. It demonstrates static path modeling; it is not live AWS verification.

The official [TerraGoat repository](https://github.com/bridgecrewio/terragoat) warns that it contains intentionally vulnerable infrastructure and includes AWS deployment instructions. This guide only uses its Terraform as input to a plan; it does not deploy it.
