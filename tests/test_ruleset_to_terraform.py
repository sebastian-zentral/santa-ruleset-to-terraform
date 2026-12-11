import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_DIR / "scripts"))

import ruleset_to_terraform as rtt  # noqa: E402


class FakeAPI:
    def __init__(self, configurations, rules):
        self.configurations = configurations
        self.rules = rules

    def get(self, path, **params):
        if path == "santa/configurations/":
            return [c for c in self.configurations if c["name"] == params["name"]]
        if path == "santa/rules/":
            return [r for r in self.rules if r["configuration"] == params["configuration_id"]]
        raise AssertionError(path)


class ConverterTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.rulesets_dir = Path(self.tmp.name) / "rulesets"
        self.output_dir = Path(self.tmp.name) / "terraform"
        self.rulesets_dir.mkdir()
        self.output_dir.mkdir()

    def write_ruleset(self, data, filename="ruleset.json"):
        (self.rulesets_dir / filename).write_text(json.dumps(data))

    def ruleset(self, *rules, name="Test", configurations=("Default",)):
        return {"name": name, "configurations": list(configurations), "rules": list(rules)}

    def run_main(self, *args):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = rtt.main(["--rulesets-dir", str(self.rulesets_dir), "--output-dir", str(self.output_dir),
                             *args])
        return code, out.getvalue(), err.getvalue()

    def assertErrors(self, data, *fragments):
        self.write_ruleset(data)
        with self.assertRaises(rtt.ConversionError) as cm:
            rtt.load_rulesets(self.rulesets_dir)
        joined = "\n".join(cm.exception.errors)
        for fragment in fragments:
            self.assertIn(fragment, joined)

    # the example of the repository

    def test_example_ruleset_is_up_to_date(self):
        code = rtt.main(["--rulesets-dir", str(REPO_DIR / "rulesets"),
                         "--output-dir", str(REPO_DIR / "terraform"), "--check"])
        self.assertEqual(code, 0)

    # conversion

    def test_rule_attributes(self):
        self.write_ruleset(self.ruleset({
            "rule_type": "BINARY",
            "identifier": "A" * 64,
            "policy": "BLOCKLIST",
            "custom_msg": "No ${var} here",
            "custom_url": "https://example.com",
            "description": "Line 1\nLine 2",
            "serial_numbers": ["S2", "S1", "S1"],
            "excluded_primary_users": ["u@example.com"],
            "tags": ["Dev Team"],
            "excluded_tags": ["it-admins"],
        }))
        files = rtt.render(rtt.load_rulesets(self.rulesets_dir))
        self.assertEqual(
            files["santa_rules_test.tf"].split("\n\n", 1)[1],
            'resource "zentral_santa_rule" "default_binary_aaaaaaaaaaaa_blocklist" {\n'
            '  configuration_id       = data.zentral_santa_configuration.default.id\n'
            '  target_type            = "BINARY"\n'
            f'  target_identifier      = "{"a" * 64}"\n'
            '  policy                 = "BLOCKLIST"\n'
            '  description            = "Line 1\\nLine 2"\n'
            '  custom_message         = "No $${var} here"\n'
            '  custom_url             = "https://example.com"\n'
            '  serial_numbers         = ["S1", "S2"]\n'
            '  excluded_primary_users = ["u@example.com"]\n'
            '  tag_ids                = [data.zentral_tag.dev_team.id]\n'
            '  excluded_tag_ids       = [data.zentral_tag.it_admins.id]\n'
            '}\n'
        )
        self.assertIn('data "zentral_tag" "dev_team" {\n  name = "Dev Team"\n}', files["santa_lookups.tf"])
        self.assertIn('data "zentral_santa_configuration" "default" {\n  name = "Default"\n}',
                      files["santa_lookups.tf"])

    def test_one_resource_per_configuration(self):
        self.write_ruleset(self.ruleset({"rule_type": "TEAMID", "identifier": "eqhxz8m8av", "policy": "ALLOWLIST"},
                                        configurations=["Default", "2nd config"]))
        content = rtt.render(rtt.load_rulesets(self.rulesets_dir))["santa_rules_test.tf"]
        self.assertIn('"default_teamid_eqhxz8m8av_allowlist"', content)
        self.assertIn('"n_2nd_config_teamid_eqhxz8m8av_allowlist"', content)
        self.assertIn('target_identifier = "EQHXZ8M8AV"', content)

    def test_short_hash_clash_uses_full_identifier(self):
        self.write_ruleset(self.ruleset(
            {"rule_type": "BINARY", "identifier": "a" * 63 + "1", "policy": "ALLOWLIST"},
            {"rule_type": "BINARY", "identifier": "a" * 63 + "2", "policy": "ALLOWLIST"},
        ))
        content = rtt.render(rtt.load_rulesets(self.rulesets_dir))["santa_rules_test.tf"]
        self.assertIn(f'"default_binary_{"a" * 63}1_allowlist"', content)
        self.assertIn(f'"default_binary_{"a" * 63}2_allowlist"', content)

    def test_legacy_sha256_attribute(self):
        self.write_ruleset(self.ruleset({"rule_type": "CERTIFICATE", "sha256": "b" * 64, "policy": "ALLOWLIST"}))
        content = rtt.render(rtt.load_rulesets(self.rulesets_dir))["santa_rules_test.tf"]
        self.assertIn(f'target_identifier = "{"b" * 64}"', content)

    # validation

    def test_configurations_required(self):
        data = self.ruleset({"rule_type": "TEAMID", "identifier": "EQHXZ8M8AV", "policy": "ALLOWLIST"})
        del data["configurations"]
        self.assertErrors(data, "configurations is required")

    def test_invalid_rules(self):
        self.assertErrors(
            self.ruleset(
                {"rule_type": "TEAMID", "identifier": "EQHXZ8M8AV", "policy": "ALLOWLIST_COMPILER"},
                {"rule_type": "TEAMID", "identifier": "EQHXZ8M8AV", "policy": "ALLOWLIST", "custom_msg": "x"},
                {"rule_type": "CDHASH", "identifier": "123", "policy": "ALLOWLIST"},
                {"rule_type": "SIGNINGID", "identifier": "com.apple.Terminal", "policy": "ALLOWLIST"},
                {"rule_type": "TEAMID", "identifier": "EQHXZ8M8AV", "policy": "ALLOWLIST", "tags": ["a"],
                 "excluded_tags": ["a"]},
                {"rule_type": "TEAMID", "identifier": "EQHXZ8M8AV", "policy": "ALLOWLIST", "custom_mesage": "x"},
                {"rule_type": "TEAMID", "identifier": "EQHXZ8M8AV", "policy": "REMOVE"},
            ),
            "rules[0].policy: ALLOWLIST_COMPILER is only available",
            "rules[1]: custom_msg and custom_url are only valid for a BLOCKLIST rule",
            "rules[2].identifier: invalid CDHASH identifier",
            "rules[3].identifier: invalid SIGNINGID identifier",
            "rules[4]: a in both tags and excluded_tags",
            "rules[5]: unknown attribute custom_mesage",
            "rules[6].policy: must be one of",
        )

    def test_duplicated_rule(self):
        rule = {"rule_type": "TEAMID", "identifier": "EQHXZ8M8AV", "policy": "ALLOWLIST"}
        self.assertErrors(self.ruleset(rule, dict(rule, identifier="eqhxz8m8av")),
                          "rules[1]: same rule_type, identifier and policy as rules[0]")

    def test_same_rule_in_two_rulesets(self):
        rule = {"rule_type": "TEAMID", "identifier": "EQHXZ8M8AV", "policy": "ALLOWLIST"}
        self.write_ruleset(self.ruleset(rule, name="One"), "one.json")
        self.write_ruleset(self.ruleset(rule, name="Two"), "two.json")
        with self.assertRaises(rtt.ConversionError) as cm:
            rtt.load_rulesets(self.rulesets_dir)
        self.assertIn("Default/TEAMID/EQHXZ8M8AV/ALLOWLIST is also in", cm.exception.errors[0])

    # files

    def test_write_check_and_cleanup(self):
        self.write_ruleset(self.ruleset({"rule_type": "TEAMID", "identifier": "EQHXZ8M8AV", "policy": "ALLOWLIST"}))
        (self.output_dir / "santa_rules_old.tf").write_text(rtt.GENERATED_MARKER + ".\n")
        (self.output_dir / "provider.tf").write_text("# hand written\n")
        self.assertEqual(self.run_main("--check")[0], 1)
        code, out, _ = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("santa_rules_old.tf", out)
        self.assertEqual(sorted(p.name for p in self.output_dir.iterdir()),
                         ["provider.tf", "santa_lookups.tf", "santa_rules_test.tf"])
        self.assertEqual(self.run_main("--check")[0], 0)

    def test_invalid_ruleset_exit_code(self):
        self.write_ruleset({"name": "Test"})
        code, _, err = self.run_main()
        self.assertEqual(code, 2)
        self.assertIn("configurations is required", err)

    # imports

    def test_imports(self):
        self.write_ruleset(self.ruleset(
            {"rule_type": "TEAMID", "identifier": "EQHXZ8M8AV", "policy": "ALLOWLIST"},
            {"rule_type": "TEAMID", "identifier": "UBF8T346G9", "policy": "BLOCKLIST"},
            {"rule_type": "TEAMID", "identifier": "ZMCG7MLDV9", "policy": "ALLOWLIST"},
        ))
        rulesets = rtt.load_rulesets(self.rulesets_dir)

        def api_rule(pk, identifier, policy, ruleset):
            return {"id": pk, "configuration": 7, "target_type": "TEAMID", "target_identifier": identifier,
                    "policy": policy, "ruleset": ruleset}

        api = FakeAPI([{"id": 7, "name": "Default"}], [
            api_rule(11, "EQHXZ8M8AV", 1, 3),     # imported
            api_rule(12, "UBF8T346G9", 1, 3),     # another policy: the BLOCKLIST rule is created
            api_rule(13, "ZMCG7MLDV9", 1, None),  # a manual rule is not imported
            api_rule(14, "9BNSXJN65R", 1, 3),     # in the ruleset, not in the file
        ])
        rule_ids, warnings = rtt.find_rule_ids(rulesets, api)
        self.assertEqual(rule_ids, {("Default", "TEAMID", "EQHXZ8M8AV", "ALLOWLIST"): 11})
        joined = "\n".join(warnings)
        self.assertIn("Default/TEAMID/UBF8T346G9/BLOCKLIST: not in Zentral, it will be created", joined)
        self.assertIn("rule 13 is not from a ruleset, not imported", joined)
        self.assertIn("rule 14 (TEAMID/9BNSXJN65R) is in Zentral but not in the file", joined)
        content = rtt.render(rulesets, rule_ids)[rtt.IMPORTS_FILENAME]
        self.assertIn('import {\n  to = zentral_santa_rule.default_teamid_eqhxz8m8av_allowlist\n  id = "11"\n}',
                      content)

    def test_imports_file_kept_without_imports_flag(self):
        self.write_ruleset(self.ruleset({"rule_type": "TEAMID", "identifier": "EQHXZ8M8AV", "policy": "ALLOWLIST"}))
        self.run_main()
        (self.output_dir / rtt.IMPORTS_FILENAME).write_text(rtt.GENERATED_MARKER + ".\n")
        self.assertEqual(self.run_main("--check")[0], 0)
        self.assertTrue((self.output_dir / rtt.IMPORTS_FILENAME).exists())


if __name__ == "__main__":
    unittest.main()
