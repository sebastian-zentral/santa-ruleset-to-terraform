# Santa ruleset to Terraform

An example setup that moves Zentral Santa rules from the deprecated ruleset update API
(`POST /api/santa/rulesets/update/`) to Terraform, with the `zentral_santa_rule` resource of the
[Zentral provider](https://registry.terraform.io/providers/zentralopensource/zentral/latest).

The rulesets stay the source of truth during the migration. A converter turns them into Terraform, and a
GitHub Action runs it. At the end, the generated files become ordinary Terraform files, and the rulesets
are deleted.

## Layout

| Path | What |
| --- | --- |
| [`rulesets/`](rulesets/) | The rulesets, one per file, in the format of the ruleset update API (JSON, or YAML with PyYAML). |
| [`scripts/ruleset_to_terraform.py`](scripts/ruleset_to_terraform.py) | The converter. Python 3.11+, standard library only. |
| [`terraform/`](terraform/) | The Terraform root module. `provider.tf` and `variables.tf` are written by hand, the `santa_*.tf` files are generated. |
| [`action.yml`](action.yml) | The composite action that runs the converter. |
| [`.github/workflows/ruleset-to-terraform.yml`](.github/workflows/ruleset-to-terraform.yml) | The workflow that uses it. |
| [`tests/`](tests/) | The tests of the converter. |

## The conversion

```bash
python3 scripts/ruleset_to_terraform.py
```

For each ruleset, the converter writes `terraform/santa_rules_<ruleset>.tf`. It writes one `zentral_santa_rule`
for each rule **and each configuration** of the ruleset, because a Terraform rule belongs to one configuration.
`terraform/santa_lookups.tf` holds the `zentral_santa_configuration` and `zentral_tag` data sources the rules refer to.

| Ruleset | Terraform |
| --- | --- |
| `configurations` (names) | one resource per configuration, `configuration_id` from a data source |
| `rule_type` | `target_type` |
| `identifier` (or the legacy `sha256`) | `target_identifier`, normalized like Zentral does |
| `policy` | `policy` |
| `custom_msg`, `custom_url`, `description` | `custom_message`, `custom_url`, `description` |
| `serial_numbers`, `primary_users` and their exclusions | the same attributes |
| `tags`, `excluded_tags` (names) | `tag_ids`, `excluded_tag_ids`, from data sources |

The resource names are `<configuration>_<type>_<identifier>_<policy>`, with the hashes cut to 12 characters
unless two rules clash. They do not include the ruleset: they stay meaningful once the rulesets are gone.

The converter refuses what the API refuses: an unknown policy or rule type, an invalid identifier,
`ALLOWLIST_COMPILER` on a `TEAMID` or `CERTIFICATE` rule, a custom message on a policy other than `BLOCKLIST`,
a value both in a scope and in its exclusion, and the same rule twice. It also refuses a ruleset without
`configurations`. The API applies such a ruleset to **every** configuration, so list the configurations it was posted to.

Options:

* `--check`: change nothing, exit 1 if the generated files are out of date.
* `--imports`: also write `terraform/santa_rules_imports.tf`, see below. Needs `ZTL_API_BASE_URL` and `ZTL_API_TOKEN`,
  the same variables as the provider.

## The migration path

### 1. Freeze the rulesets

Stop whatever posts the rulesets to `/api/santa/rulesets/update/`. From now on, a change goes through this repository.
Copy the rulesets as they were last posted into `rulesets/`.

### 2. Generate the Terraform and the import blocks

Run the workflow by hand (Actions › Santa ruleset to Terraform › Run workflow), with **imports** checked. Or run:

```bash
ZTL_API_BASE_URL=https://zentral.example.com/api/ ZTL_API_TOKEN=… \
python3 scripts/ruleset_to_terraform.py --imports
```

The import blocks hand the rules the ruleset API created over to Terraform. Without them, Terraform would try to
create rules on the same target and policy, and Zentral would refuse them. Deleting the ruleset rules first works too,
but the machines would lose these rules until the next apply and their next sync. That is not acceptable in `LOCKDOWN`.

Read the warnings:

* *not in Zentral, it will be created*: the file has a rule the last post did not have.
* *in Zentral but not in the file*: the last post had a rule the file does not have. Terraform will not manage it.
  Add it to the ruleset, or delete it in Zentral.
* *not from a ruleset, not imported*: a manual rule holds the same target and policy.

### 3. Plan and apply

```bash
cd terraform
terraform init
terraform plan
```

The plan must show one import for each rule, nothing to add and nothing to destroy. If it shows a change,
the file is not what was last posted: fix the file, or accept the change. Then apply, and delete
`santa_rules_imports.tf`.

The imported rules keep their link to the ruleset in Zentral (`ruleset_id` is read-only): the console still refuses to
edit them, and posting the ruleset again would change them behind Terraform's back. Do not post it again.

### 4. Change rules through pull requests

Edit the ruleset, run the converter, and open a pull request with both. The workflow runs on each pull request. It tests
the converter and fails if the generated files are out of date, with their diff in the job summary. It also runs
`terraform fmt` and `terraform validate`. Add your `terraform plan` and `apply` steps, with your backend and
your token, where you run Terraform today.

### 5. Leave the rulesets behind

Once every ruleset is migrated:

1. Remove the first comment line of each generated file (`# Generated by scripts/ruleset_to_terraform.py.`), so
   that the converter no longer owns it.
2. Delete `rulesets/`, `scripts/`, `tests/`, `action.yml` and the workflow.
3. Turn off the `enable_ruleset_update_api` option of the santa app in the Zentral configuration.

From then on, the `zentral_santa_rule` resources are edited directly.

## The workflow

* **On pull requests**: converter tests, `--check`, `terraform fmt -check` and `terraform validate`.
* **By hand** (`workflow_dispatch`): converts, and opens a pull request with the changes. With **imports** checked, it
  reads the rule ids from Zentral with the `ZTL_API_BASE_URL` and `ZTL_API_TOKEN` repository secrets. The token only
  needs to view the Santa configurations and rules. To open the pull request, the repository must allow it:
  Settings › Actions › General › *Allow GitHub Actions to create and approve pull requests*.

## Tests

```bash
python3 -m unittest discover -s tests -v
```
