# PathGuard — AWS Cloud Security

PathGuard is a local-first security gate that compares Terraform plan JSON between a base branch and a pull request. It builds a compact security graph, finds entry-to-sensitive-asset paths, reports only paths added by the change, and ranks graph edges by how many new paths they affect.

## What works in this MVP

- Reads `terraform show -json` output and nested Terraform modules.
- Models internet ingress, EC2 and Lambda workloads, instance profiles and roles, selected IAM policy permissions, and S3/RDS/DynamoDB/Secrets Manager assets.
- Finds paths through public workloads, role use, S3 read access, role assumption, PassRole plus compute creation, and public S3 ACL/policy exposure.
- Diffs paths by resource and relationship sequence; reports severity, rationale, and MITRE ATT&CK for Cloud technique references.
- Bundles a pinned subset of 178 official MITRE ATT&CK cloud, identity, SaaS, and container technique records, including descriptions, tactics, platform tags, and source links.
- Offers an opt-in OpenAI explanation step that can explain detected paths and review retrieved ATT&CK candidates. It cannot add graph edges or change the set of detected paths.
- Uses a minimum-cardinality cut over the reported path graph to find the smallest set of modeled edges that breaks every reported path.
- Imports Checkov, Trivy, and Grype JSON findings. A critical image CVE becomes a graph entry point only when `image_workloads` explicitly maps the scanner image identifier to a Terraform workload and that workload is internet-exposed.
- Produces Markdown or JSON reports and returns a failing exit code on configurable critical/high paths.
- Includes a GitHub Actions workflow and a self-contained vulnerable plan fixture.

The analyzer is a research prototype: Terraform unknown values, all AWS policy semantics, network routing/NACLs, cross-account trust conditions, and Kubernetes identity are not fully modeled. LocalStack replay currently reproduces direct public S3 reads in a disposable bucket; it does not emulate the target stack or validate IAM role and network chains. Treat results as hypotheses until the unsupported cases are implemented and evaluated.

## Install

Python 3.10+ and Terraform 1.5+ are required. Install PathGuard and the GUI dependencies:

```bash
python -m pip install -e . -r requirements.txt
```

Start the GUI with `streamlit run app.py`. Upload base and pull request Terraform plan JSON files, optionally add scanner reports, set entry points/crown jewels in the sidebar JSON, and click **Analyze pull request**. Check **Try the included vulnerable demo** to explore the sample path without uploading plans. The page shows the new paths, gate verdict, ranked fixes, scanner findings, and report downloads. The command-line workflow remains available for CI.

The bundled ATT&CK catalog is derived from MITRE's official [STIX data](https://github.com/mitre-attack/attack-stix-data). It is pinned to the commit recorded in `pathguard/data/NOTICE.md` so reports are repeatable. Refresh it deliberately with `python scripts/update_attack_catalog.py --commit <MITRE-GIT-SHA>` and review the data change before committing it. MITRE describes STIX as its machine-readable ATT&CK representation ([ATT&CK data and tools](https://attack.mitre.org/resources/attack-data-and-tools/)). Mappings in PathGuard are candidate associations selected by rules, not evidence that an attacker performed a technique.

## Optional AI explanation

The optional AI explanation is disabled by default and does not affect graph construction, path detection, severity, or the CI gate. PathGuard supports Gemini (`GEMINI_API_KEY`) and OpenAI (`PATHGUARD_OPENAI_API_KEY` or `OPENAI_API_KEY`). It sends only detected path nodes, edge explanations, candidate ATT&CK records, and ranked fix edges; it does not send the full Terraform plan. Structured output restricts technique IDs and suggested fixes to the candidate records and graph edges PathGuard supplied. Use it only if your organization permits sending those resource names and metadata to the provider. API usage may incur charges.

For Gemini, set the key in the same terminal before starting the GUI. In Windows Command Prompt:

```cmd
set "GEMINI_API_KEY=YOUR_GEMINI_API_KEY"
set "PATHGUARD_AI_MODEL=gemini-2.5-flash"
streamlit run app.py
```

In PowerShell, use:

```powershell
$env:GEMINI_API_KEY = "YOUR_GEMINI_API_KEY"
$env:PATHGUARD_AI_MODEL = "gemini-2.5-flash"
streamlit run app.py
```

For OpenAI instead, set `PATHGUARD_OPENAI_API_KEY` and use a supported OpenAI model, such as `gpt-4.1-mini`:

```powershell
$env:PATHGUARD_OPENAI_API_KEY = "YOUR_API_KEY"
$env:PATHGUARD_AI_MODEL = "gpt-4.1-mini"
streamlit run app.py
```

Alternatively, copy `.env.example` to `.env` in the project root and add your keys there. PathGuard reads this local file when AI explanation is requested, and `.env` is excluded from Git. Do not share or commit the populated file. If both `GROQ_API_KEY` and `GEMINI_API_KEY` are set, Groq is selected first.

Then check **Add AI explanation**. The key remains server-side in the environment and is not a GUI field. The AI is constrained to ATT&CK IDs and graph edges already supplied by PathGuard; its commentary is still a suggestion for a person to review. You can also use `pathguard --plan pr-plan.json --ai-explain` in the CLI. MITRE catalog refreshes use the official STIX bundle and are deliberately version-pinned for repeatable reports.

## Make plans and analyze a change

Generate plans in environments that can initialize the configuration (for real AWS plans, configure credentials and backend appropriately):

```bash
terraform init
terraform plan -out=change.tfplan
terraform show -json change.tfplan > pr-plan.json
```

Generate a second JSON plan from the base revision, then run:

```bash
pathguard --base base-plan.json --plan pr-plan.json \
  --config pathguard.example.json --output pathguard-report.md
```

For a single plan without differential filtering:

```bash
pathguard --plan pr-plan.json --format json --output report.json --fail-on high
```

The command exits `1` when the selected severity threshold is reached, `0` when the gate passes, and `2` for malformed inputs or execution errors. `--fail-on critical` is the default; use `--fail-on never` to report without gating.

## Configuration and scanner input

`entry_points` and `crown_jewels` accept Terraform addresses or `Name` tag values. Common data resource types are crown jewels by default. Add sensitivity overrides as integers (1-3):

```json
{
  "entry_points": ["aws_lambda_function.public_api"],
  "crown_jewels": ["aws_s3_bucket.payroll"],
  "sensitivity": {"aws_s3_bucket.payroll": 3}
}
```

Scanner outputs can be added with `--checkov checkov.json`, `--trivy trivy.json`, and/or `--grype grype.json`. For example:

```bash
checkov -d . -o json > checkov.json
trivy image --format json --output trivy.json example/app:latest
grype example/app:latest -o json > grype.json
```

Unmapped scanner findings remain contextual report inputs. Only explicitly mapped critical Trivy/Grype findings on internet-exposed workloads add a vulnerability entry node.

To link critical container findings to an exposed workload, use the scanner's image identifier as the key and the Terraform address as the value:

```json
{
  "image_workloads": {
    "example/app:latest": "aws_instance.web"
  }
}
```

For Grype, PathGuard reads the scanned image name from `source.target.userInput` where available. Verify the identifier matches your scanner output exactly. In differential mode, the current scanner evidence is held constant across base and PR so this gate attributes new paths to infrastructure reachability changes; it does not yet diff image vulnerabilities.

## LocalStack replay

Install the optional verifier dependency and start LocalStack with S3 enabled:

```bash
python -m pip install -e '.[verify]'
docker run --rm -p 4566:4566 -e SERVICES=s3 localstack/localstack
pathguard --base base-plan.json --plan pr-plan.json --verify-localstack
```

The verifier only connects to localhost/loopback. It creates an isolated, uniquely named bucket, attempts an anonymous object read, and cleans up the fixture. `confirmed_reproduction` confirms the public S3 rule against LocalStack's emulator, not access to the real target. Role-based and network paths are reported as unsupported.

## Examples

The files in `examples/` include vulnerable and fixed EC2 → role → S3 plans, plus a direct public S3 exposure for the LocalStack verifier. Run:

```bash
pathguard --base examples/base-plan.json --plan examples/pr-plan.json --output pathguard-report.md
```

With LocalStack running, exercise the supported direct-public-S3 replay:

```bash
pathguard --base examples/base-plan.json --plan examples/public-s3-plan.json --verify-localstack --fail-on never
```

## GitHub Actions setup

The included workflow expects a Terraform root in `terraform/` and uses `terraform plan` for base and PR revisions. It starts LocalStack with S3 enabled for the optional verifier. Adjust provider/backend settings and variable files for your project. The sample provider points at LocalStack on `localhost:4566`. Base and PR plans must use equivalent variables and provider state. The workflow adds the Markdown report to the job summary and pull request.

## Evaluation plan

An evaluation runner and synthetic smoke dataset are included. Run `python scripts/evaluate.py` to produce `evaluation/results.json`, containing precision, recall, false positives/negatives, F1, and runtime. The fixture is only a plumbing check, not a benchmark. For the course results, add manually labeled CloudGoat/TerraGoat scenarios, run Checkov and Prowler on those same inputs, and record their findings as finding-level baselines; they are not directly comparable to path-level recall. The benchmark is not complete until those external scenarios are labeled and results are collected.

For step-by-step Windows instructions to analyze a TerraGoat checkout without applying it, see [TERRAGOAT_TESTING.md](TERRAGOAT_TESTING.md).

## Project structure

```text
pathguard/               graph, Terraform parser, path engine, scanner adapters, LocalStack verifier, reports, CLI
pathguard/data/          pinned cloud/container subset of MITRE ATT&CK STIX data
app.py                   Streamlit review interface
scripts/evaluate.py      labeled-path evaluation runner
scripts/update_attack_catalog.py  refresh the pinned MITRE subset
examples/                base and vulnerable plan JSON
terraform/               LocalStack-friendly demo fixture
.github/workflows/       pull request integration
```
# Path-Guard--AWS-Cloud-Security
>>>>>>> 5e6c77d2c4126f2a592a871adfd312b7655a57f1
