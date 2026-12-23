import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
import unicodedata
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import sweep
from leak_sweep_reporting import mask, md_code, render_md


class EmptyAnalyzer:
    def analyze(self, **_kwargs):
        return []


def _git(repo, *args, **kwargs):
    return subprocess.run(("git", "-C", repo, *args), check=True, capture_output=True, **kwargs)


def _init_repo(repo, name="Test User"):
    for args in (("init", "-q"), ("config", "user.email", "test@example.invalid"),
                 ("config", "user.name", name)):
        _git(repo, *args)


def _commit_all(repo, message):
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "--no-gpg-sign", "-m", message)


class SweepRegressionTests(unittest.TestCase):
    def test_fast_scan_also_runs_for_prose_with_presidio_enabled(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "identity.md").write_text("ID: 15108695088\n", encoding="utf-8")
            result = sweep.empty_result({"name": "fixture", "isPrivate": True})

            sweep.scan_tree(root, result, None, [], EmptyAnalyzer(),
                            use_gitleaks=False, regions=["NO"])

            hits = [(p["entity"], p["value"], p.get("country")) for p in result["pii"]]
            self.assertIn(("NATIONAL_ID", "15108695088", "NO"), hits)

    def test_no_regions_means_no_national_id(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "id.md").write_text("15108695088\n", encoding="utf-8")
            result = sweep.empty_result({"name": "fixture", "isPrivate": True})
            sweep.scan_tree(root, result, None, [], None, use_gitleaks=False, regions=[])
            self.assertFalse(any(p["entity"] == "NATIONAL_ID" for p in result["pii"]))

    def test_split_gitleaks_routes_national_id_with_country(self):
        findings = [
            {"RuleID": "national-id-NO", "Secret": "15108695088", "File": "a"},
            {"RuleID": "national-id-NO", "Secret": "12345678901", "File": "b"},  # invalid → dropped
            {"RuleID": "generic-api-key", "Secret": "AKIA", "File": "c"},
        ]
        secrets, watch, ids = sweep.split_gitleaks(findings, [], ["NO"])
        self.assertEqual(len(ids), 1)
        self.assertEqual((ids[0]["country"], ids[0]["type"]), ("NO", "fødselsnummer"))
        self.assertEqual(len(secrets), 1)

    def test_gitleaks_config_includes_national_id_rule(self):
        config = sweep.gitleaks_config_text(["Ola"], ["NO"])
        self.assertIn('id = "national-id-NO"', config)
        self.assertIn("secretGroup = 2", config)
        self.assertEqual(sweep.gitleaks_config_text([], []).count("national-id"), 0)

    def test_json_redaction_removes_secondary_secret_fields_and_masks_extras(self):
        result = sweep.empty_result({"name": "fixture", "isPrivate": True})
        secret = "abcd1234" + "SECRET5678"
        result["secrets"] = [
            {
                "RuleID": "generic",
                "Secret": secret,
                "Match": f"credential={secret}",
                "Line": f"credential={secret}",
                "Message": f"remove {secret} from the fixture",
            }
        ]
        result["national_id_history"] = [
            {
                "Secret": "15108695088", "country": "NO", "type": "fødselsnummer",
                "Match": "id=15108695088", "Line": "id=15108695088",
                "Message": "remove 15108695088 from the fixture",
            }
        ]
        result["exif"] = [
            {"field": "GPS", "file": "photo.jpg", "value": "59.9,10.7"}
        ]
        extras = {
            "gists": [
                {
                    "hits": [
                        {"entity": "CREDIT_CARD", "value": "4111111111111111"},
                        {"entity": "NATIONAL_ID", "value": "15108695088"},
                    ]
                }
            ]
        }

        payload = {
            "results": sweep.redact_results([result], raw=False),
            "extras": sweep.redact_extras(extras, raw=False),
        }
        serialized = json.dumps(payload, ensure_ascii=False)

        self.assertNotIn(secret, serialized)
        self.assertNotIn("15108695088", serialized)
        self.assertNotIn("4111111111111111", serialized)
        self.assertNotIn("59.9,10.7", serialized)
        self.assertNotIn("Match", serialized)
        self.assertNotIn("Line", serialized)

    def test_national_id_is_masked_and_labelled_in_report(self):
        result = sweep.empty_result({"name": "R", "isPrivate": False})
        result["pii"] = [{"entity": "NATIONAL_ID", "value": "15108695088",
                          "country": "NO", "type": "fødselsnummer", "file": "f", "line": 1}]
        meta = {"when": "now", "user": "u", "terms": 0, "presidio": False}
        report = render_md([result], meta)
        self.assertNotIn("15108695088", report)
        self.assertIn("NO", report)
        masked = sweep.redact_results([result], raw=False)[0]["pii"][0]["value"]
        self.assertNotEqual(masked, "15108695088")

    def test_secret_mask_does_not_reveal_short_secret_characters(self):
        secret = "shortpass"

        self.assertEqual(mask(secret), "•" * len(secret))

    def test_invalid_gitleaks_json_is_an_incomplete_scan_error(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)

            def fake_run(command, **_kwargs):
                report_path = Path(command[command.index("--report-path") + 1])
                report_path.write_text("{invalid", encoding="utf-8")
                return subprocess.CompletedProcess(command, 0, "", "")

            with patch.object(sweep, "WORK", work), patch.object(
                sweep, "_GITLEAKS_MODERN", True
            ), patch.object(sweep, "run", side_effect=fake_run):
                with self.assertRaisesRegex(RuntimeError, "invalid JSON"):
                    sweep.gitleaks_scan(work, work / "config.toml", "fixture")

            self.assertFalse((work / "fixture.gitleaks.json").exists())

    def test_file_read_errors_mark_result_incomplete(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "unreadable.txt").write_text("content", encoding="utf-8")
            result = sweep.empty_result({"name": "fixture", "isPrivate": True})

            with patch.object(sweep, "has_commits", return_value=False), patch.object(
                Path, "read_text", side_effect=OSError("denied")
            ):
                sweep.scan_tree(root, result, None, [], None, use_gitleaks=False)

            self.assertEqual(result["stats"]["file_errors"], 1)
            self.assertIn("incomplete", sweep.oneline(result))
            report = render_md(
                [result],
                {"when": "now", "user": "u", "terms": 0, "presidio": False},
            )
            self.assertIn("1 file errors", report)

    def test_exiftool_failure_marks_optional_scan_incomplete(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            result = sweep.empty_result({"name": "fixture", "isPrivate": True})

            with patch.object(sweep, "has_commits", return_value=False), patch.object(
                sweep, "binary_metadata_hits", side_effect=RuntimeError("failed")
            ):
                sweep.scan_tree(
                    root, result, None, [], None, use_gitleaks=False, exif=True
                )

            self.assertEqual(len(result["deep_errors"]), 1)
            self.assertIn("exif", result["deep_errors"][0])
            self.assertEqual(sweep.scan_error_count(result), 1)

    def test_exif_scan_skips_symlinks_that_leave_the_clone(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside, clone = root / "outside", root / "clone"
            outside.mkdir()
            clone.mkdir()
            (outside / "holiday.jpg").write_bytes(b"\xff\xd8\xff\xd9")
            (clone / "photo.jpg").write_bytes(b"\xff\xd8\xff\xd9")
            try:
                (clone / "linked.jpg").symlink_to(outside / "holiday.jpg")
            except OSError:
                self.skipTest("symlinks are not available")
            completed = subprocess.CompletedProcess([], 0, "[]", "")

            with patch.object(sweep.shutil, "which", return_value="exiftool"), patch.object(
                sweep, "run", return_value=completed
            ) as run_mock:
                sweep.binary_metadata_hits(clone, [])

            scanned = run_mock.call_args.args[0][3:]
            self.assertEqual([Path(path).name for path in scanned], ["photo.jpg"])

    def test_enabled_wiki_clone_failure_is_not_silently_ignored(self):
        repo = {
            "name": "fixture",
            "nameWithOwner": "owner/fixture",
            "hasWikiEnabled": True,
        }
        failed = subprocess.CompletedProcess([], 1, "", "")

        with tempfile.TemporaryDirectory() as td, patch.object(
            sweep, "WORK", Path(td)
        ), patch.object(sweep.subprocess, "run", return_value=failed):
            with self.assertRaisesRegex(RuntimeError, "enabled wiki"):
                sweep.scan_wiki(repo, None, [], None, "NO", [], False)

        repo["hasWikiEnabled"] = False
        self.assertIsNone(sweep.scan_wiki(repo, None, [], None, "NO", [], False))

    def test_repo_listing_cap_is_reported_as_truncated(self):
        listed = [
            {
                "name": f"repo-{index}",
                "nameWithOwner": f"owner/repo-{index}",
                "isPrivate": True,
                "isFork": False,
            }
            for index in range(1000)
        ]
        completed = subprocess.CompletedProcess([], 0, json.dumps(listed), "")
        args = SimpleNamespace(owner=None, repo=None, include_forks=False)

        with patch.object(sweep, "run", return_value=completed), patch.object(
            sweep, "_self_repo", return_value="different/repo"
        ), redirect_stdout(io.StringIO()):
            repos, truncated = sweep.list_repos(args)

        self.assertEqual(len(repos), 1000)
        self.assertTrue(truncated)

    def test_search_response_without_total_is_marked_failed(self):
        completed = subprocess.CompletedProcess([], 0, "unexpected output", "")

        with patch.object(sweep.subprocess, "run", return_value=completed):
            total, items = sweep._gh_search("/search/code", "term", ".path")

        self.assertEqual((total, items), (-1, []))

    def test_invalid_actions_log_archive_is_not_silently_ignored(self):
        repo = {"nameWithOwner": "owner/fixture"}
        runs = subprocess.CompletedProcess([], 0, "123\n", "")
        invalid_zip = subprocess.CompletedProcess([], 0, b"not a zip", b"")

        with patch.object(sweep, "run", return_value=runs), patch.object(
            sweep.subprocess, "run", return_value=invalid_zip
        ):
            with self.assertRaisesRegex(RuntimeError, "valid ZIP"):
                sweep.scan_actions(repo, ["watch term"])

    def test_reports_are_private_and_names_do_not_collide(self):
        with tempfile.TemporaryDirectory() as td:
            reports = Path(td) / "reports"
            result = sweep.empty_result({"name": "fixture", "isPrivate": True})
            meta = {"when": "now", "user": "u", "terms": 0, "presidio": False}

            with patch.object(sweep, "REPORTS", reports):
                first = sweep.write_reports([result], meta, raw=False)
                second = sweep.write_reports([result], meta, raw=False)

            self.assertNotEqual(first, second)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(reports.stat().st_mode), 0o700)
                for report in reports.iterdir():
                    self.assertEqual(stat.S_IMODE(report.stat().st_mode), 0o600)

    def test_windows_private_acl_uses_current_user_sid(self):
        with tempfile.TemporaryDirectory() as td:
            private_dir = Path(td) / "private"
            private_dir.mkdir()
            completed = subprocess.CompletedProcess([], 0, "", "")
            with patch.object(sweep.os, "name", "nt"), patch.object(
                sweep, "_windows_user_sid", return_value="S-1-5-21-1234"
            ), patch.object(sweep.subprocess, "run", return_value=completed) as run_mock:
                sweep.restrict_private_path(private_dir, directory=True)

            command = run_mock.call_args.args[0]
            self.assertEqual(command[0], "icacls.exe")
            self.assertIn("/inheritance:r", command)
            self.assertIn("*S-1-5-21-1234:(OI)(CI)F", command)

    def test_watchlist_toml_does_not_drop_triple_quote_terms(self):
        config = sweep.gitleaks_config_text(["name'''suffix"])

        self.assertIn('id = "watchlist-0"', config)
        self.assertIn("name'''suffix", config)

    @unittest.skipUnless(shutil.which("git"), "git is required")
    def test_self_repo_is_only_the_tools_own_checkout(self):
        with tempfile.TemporaryDirectory() as td:
            checkout = Path(td).resolve()
            nested = checkout / ".venv" / "lib" / "site-packages"
            nested.mkdir(parents=True)
            _git(checkout, "init", "-q")
            _git(checkout, "remote", "add", "origin", "https://github.com/owner/project.git")

            with patch.object(sweep, "MODULE_ROOT", checkout):
                self.assertEqual(sweep._self_repo(), "owner/project")
            with patch.object(sweep, "MODULE_ROOT", nested):
                self.assertEqual(sweep._self_repo(), "")

    def test_repo_storage_uses_owner_to_avoid_name_collisions(self):
        first = sweep.repo_storage_name(
            {"name": "shared", "nameWithOwner": "first/shared"}
        )
        second = sweep.repo_storage_name(
            {"name": "shared", "nameWithOwner": "second/shared"}
        )

        self.assertNotEqual(first, second)

    @unittest.skipUnless(shutil.which("git"), "git is required")
    def test_existing_clone_switches_to_updated_default_branch(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / "source"
            remote = root / "remote.git"
            work = root / "work"
            source.mkdir()
            for args in (
                ("init", "-q"),
                ("branch", "-M", "main"),
                ("config", "user.email", "test@example.invalid"),
                ("config", "user.name", "Test User"),
            ):
                subprocess.run(("git", "-C", source, *args), check=True)
            tracked = source / "tracked.txt"
            tracked.write_text("one\n", encoding="utf-8")
            subprocess.run(("git", "-C", source, "add", "-A"), check=True)
            subprocess.run(
                ("git", "-C", source, "commit", "-q", "--no-gpg-sign", "-m", "one"),
                check=True,
            )
            subprocess.run(("git", "clone", "-q", "--bare", source, remote), check=True)

            repo = {
                "name": "project",
                "nameWithOwner": "owner/project",
                "defaultBranchRef": {"name": "main"},
            }
            clone = work / sweep.repo_storage_name(repo)
            work.mkdir()
            subprocess.run(("git", "clone", "-q", remote, clone), check=True)

            tracked.write_text("two\n", encoding="utf-8")
            subprocess.run(("git", "-C", source, "add", "-A"), check=True)
            subprocess.run(
                ("git", "-C", source, "commit", "-q", "--no-gpg-sign", "-m", "two"),
                check=True,
            )
            subprocess.run(("git", "-C", source, "push", "-q", remote, "main"), check=True)

            with patch.object(sweep, "WORK", work), patch.object(
                sweep, "_github_repo_from_url", return_value="owner/project"
            ):
                updated = sweep.clone_or_update(repo)

            branch = subprocess.run(
                ("git", "-C", updated, "branch", "--show-current"),
                check=True, capture_output=True, text=True,
            ).stdout.strip()
            self.assertEqual(branch, "")
            self.assertEqual((updated / "tracked.txt").read_text(encoding="utf-8"), "two\n")

    def test_installed_data_root_is_private_home_directory(self):
        with tempfile.TemporaryDirectory() as td:
            module_root = Path(td) / "site-packages"
            home = Path(td) / "home"
            with patch.dict(os.environ, {"LEAK_SWEEP_HOME": str(Path(td) / "unsafe")}), \
                    patch.object(sweep, "MODULE_ROOT", module_root), \
                    patch.object(Path, "home", return_value=home):
                self.assertEqual(sweep._data_root(), (home / ".leak-sweep").resolve())

    def test_ensure_private_dirs_bootstraps_missing_installed_data_root(self):
        with tempfile.TemporaryDirectory() as td:
            module_root = Path(td) / "site-packages"
            home = Path(td) / "home"
            home.mkdir()  # Path.home() always exists; only .leak-sweep is missing
            root = home / ".leak-sweep"
            with patch.object(sweep, "MODULE_ROOT", module_root), \
                    patch.object(sweep, "ROOT", root), \
                    patch.object(sweep, "WORK", root / "work"), \
                    patch.object(sweep, "REPORTS", root / "reports"):
                sweep.ensure_private_dirs()

                self.assertTrue((root / "work").is_dir())
                self.assertTrue((root / "reports").is_dir())
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)

    def test_ensure_private_dirs_leaves_source_checkout_root_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "checkout"
            root.mkdir()
            if os.name != "nt":
                os.chmod(root, 0o755)
            with patch.object(sweep, "MODULE_ROOT", root), \
                    patch.object(sweep, "ROOT", root), \
                    patch.object(sweep, "WORK", root / "work"), \
                    patch.object(sweep, "REPORTS", root / "reports"):
                sweep.ensure_private_dirs()

                self.assertTrue((root / "work").is_dir())
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o755)

    def test_watchlist_ignores_a_utf8_byte_order_mark(self):
        with tempfile.TemporaryDirectory() as td:
            personal = Path(td) / "personal.txt"
            personal.write_text("# my identifiers\nkari@example.invalid\n", encoding="utf-8-sig")

            with patch.object(sweep, "PERSONAL_FILE", personal):
                self.assertEqual(sweep.load_watchlist(), ["kari@example.invalid"])

            personal.write_text("kari@example.invalid\nKari Østby\n", encoding="utf-8-sig")
            with patch.object(sweep, "PERSONAL_FILE", personal):
                self.assertEqual(sweep.load_watchlist(), ["kari@example.invalid", "Kari Østby"])

    def test_known_region_flags_unknown_iso_codes(self):
        self.assertTrue(sweep.known_region("NO"))
        self.assertTrue(sweep.known_region("gb"))  # case-insensitive
        self.assertFalse(sweep.known_region("ZZ"))

    def test_markdown_code_spans_cannot_be_closed_by_untrusted_text(self):
        value = "path` ![remote](https://example.invalid/pixel)"

        rendered = md_code(value)

        self.assertTrue(rendered.startswith("`` "))
        self.assertTrue(rendered.endswith(" ``"))
        self.assertIn(value, rendered)

    def test_report_wraps_untrusted_scan_errors_in_code(self):
        value = "![remote](https://example.invalid/pixel)"
        result = sweep.empty_result({"name": "fixture", "isPrivate": True})
        result["error"] = value

        report = render_md(
            [result],
            {"when": "now", "user": "u", "terms": 0, "presidio": False},
        )

        self.assertIn(f"⚠ {md_code(value)}", report)

    @unittest.skipUnless(shutil.which("git"), "git is required")
    def test_history_checks_decode_utf8_and_survive_legacy_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_repo(repo, name="Kari Østby")
            (repo / "a.txt").write_text("x\n", encoding="utf-8")
            _commit_all(repo, "one")
            tree = _git(repo, "rev-parse", "HEAD^{tree}", text=True).stdout.strip()
            head = _git(repo, "rev-parse", "HEAD", text=True).stdout.strip()
            # A Latin-1 author without an encoding header, as in history imported from old tools.
            legacy = (f"tree {tree}\nparent {head}\n".encode()
                      + b"author Ola \xd8stby <ola@example.invalid> 1700000000 +0000\n"
                      + b"committer Ola \xd8stby <ola@example.invalid> 1700000000 +0000\n"
                      + b"\nlegacy\n")
            commit = _git(repo, "hash-object", "-t", "commit", "-w", "--stdin",
                          input=legacy).stdout.decode().strip()
            _git(repo, "update-ref", "HEAD", commit)
            result = sweep.empty_result({"name": "fixture", "isPrivate": True})

            sweep.scan_tree(repo, result, None, ["Østby"], None, use_gitleaks=False)

            identities = [hit["identity"] for hit in result["identities"]]
            self.assertIn("Kari Østby <test@example.invalid>", identities)

    @unittest.skipUnless(shutil.which("git"), "git is required")
    def test_history_path_hits_match_non_ascii_terms(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_repo(repo)
            (repo / "søknad-østby.txt").write_text("x\n", encoding="utf-8")
            _commit_all(repo, "one")

            hits = sweep.history_path_hits(repo, ["Østby"])

            self.assertEqual([hit["path"] for hit in hits], ["søknad-østby.txt"])

    @unittest.skipUnless(shutil.which("git"), "git is required")
    def test_pull_request_refs_do_not_prune_branches_named_pull(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source, remote, work = root / "source", root / "remote.git", root / "work"
            source.mkdir()
            work.mkdir()
            _init_repo(source)
            _git(source, "branch", "-M", "main")
            (source / "tracked.txt").write_text("one\n", encoding="utf-8")
            _commit_all(source, "one")
            _git(source, "checkout", "-q", "-b", "pull/fix-typo")
            (source / "branch-only.txt").write_text("x\n", encoding="utf-8")
            _commit_all(source, "branch")
            _git(source, "checkout", "-q", "-b", "deleted-feature", "main")
            (source / "pr-only.txt").write_text("x\n", encoding="utf-8")
            _commit_all(source, "pull request")
            _git(source, "checkout", "-q", "main")
            subprocess.run(("git", "clone", "-q", "--bare", source, remote), check=True)
            pr_head = _git(remote, "rev-parse", "deleted-feature", text=True).stdout.strip()
            _git(remote, "update-ref", "refs/pull/7/head", pr_head)
            _git(remote, "branch", "-q", "-D", "deleted-feature")
            repo = {
                "name": "project",
                "nameWithOwner": "owner/project",
                "defaultBranchRef": {"name": "main"},
            }
            clone = work / sweep.repo_storage_name(repo)
            subprocess.run(("git", "clone", "-q", remote, clone), check=True)

            with patch.object(sweep, "WORK", work), patch.object(
                sweep, "_github_repo_from_url", return_value="owner/project"
            ):
                sweep.clone_or_update(repo)

            paths = {hit["path"] for hit in sweep.history_path_hits(clone, ["only"])}
            self.assertEqual(paths, {"branch-only.txt", "pr-only.txt"})


SELF_MATCH_TERMS = [
    "01/02/1990", "01.02.1990", "01-02-1990", "01 02 1990", "1990-02-01",
    "(022) 33/44 55", "+47 912 34 567", "+47-912-34-567", "912 34 567", "+1 (555) 123-4567",
    "555.123.4567", "(+47) 91234567",
    ",leading comma", "trailing dot.", "(brackets)", "-dash-", "'quoted'",
    "a+b(c)[d]{e}|f^g$h\\i*j?k.l", "C:\\Users\\kari", "50% off #1 & more ~tilde",
    "Kåre Østby", unicodedata.normalize("NFD", "Kåre Østby"), "Åse Ærø",
    "kari.ostby+tag@synthetic.invalid", "o'brien@synthetic.invalid",
    "Storgata 12, 0155 Oslo", "Storgata  12,\t0155 Oslo", "12 Example Street, Apt 4B",
]


class MatchingTests(unittest.TestCase):
    def test_email_regex_is_linear_on_long_runs_without_an_at_sign(self):
        for text in ("a" * 300_000, "a@" + "b" * 300_000, "x@" + "b." * 150_000):
            started = time.monotonic()
            list(sweep.EMAIL_RE.finditer(text))
            self.assertLess(time.monotonic() - started, 5)

    def test_email_regex_finds_an_address_after_a_long_word_run(self):
        found = [m.group(0) for m in sweep.EMAIL_RE.finditer("a" * 70 + ".ola@outlook.com")]
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0].endswith("ola@outlook.com"))
        started = time.monotonic()
        list(sweep.EMAIL_RE.finditer("a" * 500_000))
        self.assertLess(time.monotonic() - started, 10)

    def test_email_regex_still_finds_normal_addresses(self):
        found = [m.group(0) for m in sweep.EMAIL_RE.finditer(
            "mail ola.nordmann+x@sub.example.co.uk, or (kari@example.no).")]
        self.assertEqual(found, ["ola.nordmann+x@sub.example.co.uk", "kari@example.no"])

    def test_terms_ignore_case_and_whitespace_layout(self):
        self.assertTrue(sweep.term_in("Kari Østby", "written by kari \n  ØSTBY"))
        self.assertTrue(sweep.term_in("123 Example Street", "123\tExample Street"))
        self.assertFalse(sweep.term_in("Kari Østby", "Kari Ostby"))

    def test_terms_match_decomposed_unicode(self):
        decomposed = unicodedata.normalize("NFD", "Kåre Nordmann")
        self.assertNotEqual(decomposed, "Kåre Nordmann")
        self.assertTrue(sweep.term_in("Kåre Nordmann", decomposed))
        self.assertTrue(sweep.term_in(decomposed, "Kåre Nordmann"))

    def test_phone_terms_match_any_separator_and_a_glued_country_code(self):
        term = "+47 912 34 567"
        for text in ("+4791234567", "tel: +47 (912) 34-567.", "+47.912.34.567\n"):
            self.assertTrue(sweep.term_in(term, text), text)
        self.assertTrue(sweep.term_in("5551234567", "+1 (555) 123-4567"))
        for local in ("91234567", "912 34 567"):
            for text in ("+4791234567", "4791234567", "004791234567", "tel:+47-91234567"):
                self.assertTrue(sweep.term_in(local, text), (local, text))
        self.assertFalse(sweep.term_in(term, "91234567"))

    def test_hit_straddling_a_hard_cut_is_found_in_chunks(self):
        old_max = sweep.MAX_FILE_BYTES
        sweep.MAX_FILE_BYTES = 2000
        try:
            for hit in ("kari.late@corp.no", "4111 1111 1111 1111", "15108695088"):
                for shift in range(-len(hit) - 2, 3):
                    text = "a" * (2000 + shift) + " " + hit + " " + "b" * 3000
                    found = set()
                    for offset, piece in sweep.text_chunks(text):
                        sweep.fast_scan(piece, "f", lambda e, v, *a, **k: found.add(v), "NO", ["NO"], offset)
                    self.assertTrue(any(hit in v or v in hit for v in found), (hit, shift))
        finally:
            sweep.MAX_FILE_BYTES = old_max

    def test_every_term_matches_itself_verbatim(self):
        for term in SELF_MATCH_TERMS:
            for text in (term, f"x {term}.", f"({term})", f"a\n{term}\nb"):
                self.assertTrue(sweep.term_in(term, text), (term, text))

    def test_terms_match_unicode_separators_and_00_prefix(self):
        self.assertTrue(sweep.term_in("01/02/1990", "born 01\u201102\u20131990"))
        self.assertTrue(sweep.term_in("+47 912 34 567", "tel 0047\u00a0912\u202f34 567"))

    @unittest.skipUnless(shutil.which("git") and shutil.which("gitleaks"),
                         "git and gitleaks are required")
    def test_every_term_matches_itself_in_gitleaks(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo, work = root / "repo", root / "work"
            repo.mkdir()
            work.mkdir()
            _init_repo(repo)
            for i, term in enumerate(SELF_MATCH_TERMS):
                (repo / f"f{i}.txt").write_text(f"before {term} after\n", encoding="utf-8")
            _commit_all(repo, "terms")
            personal = work / "personal.toml"
            personal.write_text(sweep.gitleaks_config_text(SELF_MATCH_TERMS, []), encoding="utf-8")

            with patch.object(sweep, "WORK", work):
                findings = sweep.gitleaks_scan(repo, personal, "fixture")

            found = {(f["File"], f["RuleID"]) for f in findings}
            for i, term in enumerate(SELF_MATCH_TERMS):
                self.assertIn((f"f{i}.txt", f"watchlist-{i}"), found, term)

    def test_gitleaks_rules_use_the_flexible_pattern_without_the_default_allowlist(self):
        config = sweep.gitleaks_config_text(["Kari Østby", "+47 912 34 567"], ["NO"])
        self.assertNotIn("useDefault", config)
        self.assertNotIn("[extend]", config)
        self.assertIn(json.dumps(sweep.term_regex("Kari Østby"), ensure_ascii=False), config)
        self.assertIn("useDefault = true", sweep.SECRETS_CONFIG_TEXT)

    def test_grouped_card_numbers_are_found(self):
        hits = []
        sweep.fast_scan("card 4111 1111 1111 1111 and 4111-1111-1111-1111 and 4111 1111 1111 1112",
                        "f", lambda e, v, *_a, **_k: hits.append((e, v)), "NO", [])
        self.assertEqual([v for e, v in hits if e == "CREDIT_CARD"],
                         ["4111 1111 1111 1111", "4111-1111-1111-1111"])

    def test_card_numbers_next_to_other_digits_are_found(self):
        for card in ("4111111111111111", "4111 1111 1111 1111", "378282246310005", "3782 822463 10005"):
            for text in (f"{card} 12/27 123", f"2025-12-01 {card}", f"1 {card}", f"5100 {card}",
                         f"{card}-123"):
                hits = []
                sweep.fast_scan(text, "f", lambda e, v, *_a, **_k: hits.append((e, v)), "NO", [])
                self.assertIn(("CREDIT_CARD", card), hits, text)
        hits = []
        sweep.fast_scan("4111111111111111 " + "9" * 30 + " 41111111111111112", "f",
                        lambda e, v, *_a, **_k: hits.append((e, v)), "NO", [])
        self.assertEqual([v for e, v in hits if e == "CREDIT_CARD"], ["4111111111111111"])


class FileReadingTests(unittest.TestCase):
    def test_sniff_encoding(self):
        self.assertEqual(sweep.sniff_encoding(b"plain text"), "utf-8")
        self.assertEqual(sweep.sniff_encoding("hei".encode("utf-16")), "utf-16")
        self.assertEqual(sweep.sniff_encoding("Kari Østby lives here".encode("utf-16-le")),
                         "utf-16-le")
        self.assertEqual(sweep.sniff_encoding("Kari Østby lives here".encode("utf-16-be")),
                         "utf-16-be")
        self.assertIsNone(sweep.sniff_encoding(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" + bytes(range(40))))
        self.assertEqual(sweep.sniff_encoding(b"version https://git-lfs.github.com/spec/v1\n"),
                         "lfs")

    def test_utf16_files_are_scanned_and_the_watchlist_is_matched_in_them(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "export.txt").write_bytes(
                "Kari Østby paid with 4111 1111 1111 1111\n".encode("utf-16"))
            result = sweep.empty_result({"name": "fixture", "isPrivate": True})
            with patch.object(sweep, "has_commits", return_value=False):
                sweep.scan_tree(root, result, None, ["Kari Østby"], None, use_gitleaks=False)
            found = {(p["entity"], p["value"]) for p in result["pii"]}
            self.assertIn(("WATCHLIST", "Kari Østby"), found)
            self.assertIn(("CREDIT_CARD", "4111 1111 1111 1111"), found)
            self.assertEqual(result["stats"]["skipped_binary"], 0)

    def test_big_text_files_are_scanned_in_chunks_with_correct_line_numbers(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            body = "row,1\n" * 120_000 + "late,kari.late@corp.no\n"
            self.assertGreater(len(body), sweep.MAX_FILE_BYTES)
            (root / "big.csv").write_text(body, encoding="utf-8")
            result = sweep.empty_result({"name": "fixture", "isPrivate": True})
            with patch.object(sweep, "has_commits", return_value=False):
                sweep.scan_tree(root, result, None, [], None, use_gitleaks=False)
            emails = [(p["value"], p["line"]) for p in result["pii"]
                      if p["entity"] == "EMAIL_ADDRESS"]
            self.assertEqual(emails, [("kari.late@corp.no", 120_001)])
            self.assertEqual(result["stats"]["skipped_big"], 0)

    def test_hard_cut_inside_a_very_long_line_keeps_an_overlap(self):
        text = "x" * (sweep.MAX_FILE_BYTES - 10) + "kari@example.net" + "y" * 100
        pieces = [piece for _offset, piece in sweep.text_chunks(text)]
        self.assertTrue(any("kari@example.net" in piece for piece in pieces))

    def test_lfs_pointers_and_excluded_directories_are_counted(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "node_modules").mkdir()
            (root / "node_modules" / "x.js").write_text("x", encoding="utf-8")
            (root / "model.bin").write_text(
                "version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 1\n",
                encoding="utf-8")
            result = sweep.empty_result({"name": "fixture", "isPrivate": True})
            with patch.object(sweep, "has_commits", return_value=False):
                sweep.scan_tree(root, result, None, [], None, use_gitleaks=False)
            self.assertEqual(result["stats"]["skipped_lfs"], 1)
            self.assertEqual(result["stats"]["skipped_dirs"], 1)
            self.assertEqual(len(sweep.coverage_gaps(result)), 2)
            self.assertIn("not fully read", sweep.oneline(result))


@unittest.skipUnless(shutil.which("git"), "git is required")
class HistoryTests(unittest.TestCase):
    def test_commit_and_tag_messages_are_scanned(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_repo(repo)
            (repo / "a.txt").write_text("x\n", encoding="utf-8")
            _commit_all(repo, "fix for Kari  Østby, fnr 15108695088\n\nCo-authored-by: A <a@b.no>")
            _git(repo, "tag", "-a", "v1", "-m", "released for +47 912 34 567")
            _git(repo, "tag", "light")

            hits = sweep.history_message_hits(
                repo, ["Kari Østby", "+4791234567"], "NO", ["NO"])

            pairs = {(h["entity"], h["where"].split()[0]) for h in hits}
            self.assertIn(("watchlist", "commit"), pairs)
            self.assertIn(("NATIONAL_ID", "commit"), pairs)
            self.assertIn(("watchlist", "tag"), pairs)
            self.assertFalse(any(h["entity"] == "EMAIL_ADDRESS" for h in hits))
            self.assertFalse(any(h["where"] == "tag light" for h in hits))

    def test_pull_request_ref_fetch_failure_is_reported_not_swallowed(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_repo(repo)
            _git(repo, "remote", "add", "origin", str(repo / "missing.git"))

            self.assertNotEqual(sweep.fetch_pull_refs(repo), "")

    def test_only_the_secret_rules_respect_what_the_repo_allows(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            clone = work / "clone"
            (clone / ".git").mkdir(parents=True)
            seen = {}

            def fake_run(command, **kwargs):
                seen["command"], seen["cwd"] = command, kwargs.get("cwd")
                Path(command[command.index("--report-path") + 1]).write_text("[]", encoding="utf-8")
                return subprocess.CompletedProcess(command, 0, "", "")

            with patch.object(sweep, "WORK", work), patch.object(
                sweep, "_GITLEAKS_MODERN", True
            ), patch.object(sweep, "_GITLEAKS_IGNORE_ALLOW", True), patch.object(
                sweep, "run", side_effect=fake_run
            ):
                sweep.gitleaks_scan(clone, work / "personal.toml", "fixture")

                command = seen["command"]
                self.assertEqual(Path(command[-1]), clone / ".git")
                self.assertIn("--ignore-gitleaks-allow", command)
                self.assertEqual(seen["cwd"], work)

                sweep.gitleaks_scan(clone, work / sweep.SECRETS_CONFIG_NAME, "fixture")

                command = seen["command"]
                self.assertEqual(Path(command[-1]), clone)
                self.assertNotIn("--ignore-gitleaks-allow", command)
                self.assertEqual(seen["cwd"], work)

    @unittest.skipUnless(shutil.which("gitleaks"), "gitleaks is required")
    def test_personal_rules_are_not_hidden_by_the_default_allowlist(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo, work = root / "repo", root / "work"
            repo.mkdir()
            work.mkdir()
            _init_repo(repo)
            (repo / "logo.svg").write_text("<!-- Kari Østby -->\n", encoding="utf-8")
            (repo / "go.sum").write_text("call +4791234567\n", encoding="utf-8")
            (repo / "allowed.txt").write_text("Kari Østby # gitleaks:allow\n", encoding="utf-8")
            (repo / "ignored.txt").write_text("Kari Østby\n", encoding="utf-8")
            _commit_all(repo, "one")
            head = _git(repo, "rev-parse", "HEAD", text=True).stdout.strip()
            (repo / ".gitleaksignore").write_text(
                f"{head}:ignored.txt:watchlist-0:1\n", encoding="utf-8")
            _commit_all(repo, "two")
            terms = ["Kari Østby", "+47 912 34 567"]
            personal = work / "personal.toml"
            personal.write_text(sweep.gitleaks_config_text(terms, []), encoding="utf-8")

            with patch.object(sweep, "WORK", work):
                findings = sweep.gitleaks_scan(repo, personal, "fixture")

            files = {f["File"] for f in findings}
            self.assertEqual(files, {"logo.svg", "go.sum", "allowed.txt", "ignored.txt"})

    @unittest.skipUnless(shutil.which("gitleaks"), "gitleaks is required")
    def test_secrets_marked_as_allowed_in_the_repo_stay_silent(self):
        key = "AKIA" + "Z7Q2XK5M3WR6TB4N"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo, work = root / "repo", root / "work"
            repo.mkdir()
            work.mkdir()
            _init_repo(repo)
            (repo / "leaked.txt").write_text(f"{key}\n", encoding="utf-8")
            (repo / "fixture.txt").write_text(f"{key} # gitleaks:allow\n", encoding="utf-8")
            _commit_all(repo, "one")
            secrets = work / sweep.SECRETS_CONFIG_NAME
            secrets.write_text(sweep.SECRETS_CONFIG_TEXT, encoding="utf-8")

            with patch.object(sweep, "WORK", work):
                findings = sweep.gitleaks_scan(repo, secrets, "fixture")

            self.assertEqual({f["File"] for f in findings}, {"leaked.txt"})


class DeepCheckTests(unittest.TestCase):
    def test_search_terms_are_sent_on_stdin_not_in_argv(self):
        completed = subprocess.CompletedProcess([], 0, "TOTAL 0\n", "")
        with patch.object(sweep.subprocess, "run", return_value=completed) as run_mock:
            sweep._gh_search("/search/code", '"Kari Østby"', ".path")
        self.assertNotIn("Kari", " ".join(run_mock.call_args.args[0]))
        self.assertEqual(run_mock.call_args.kwargs["input"], '"Kari Østby"')

    def test_issue_and_comment_text_is_scanned(self):
        repo = {"nameWithOwner": "owner/fixture"}

        def fake_run(cmd, **_kwargs):
            endpoint = cmd[3]
            if "/issues?" in endpoint:
                line = json.dumps({"id": 3, "text": "ring Kari Østby"})
            elif "/pulls/comments" in endpoint:
                line = json.dumps({"id": 9, "text": "fine"})
            else:
                raise RuntimeError("gh: Not Found (HTTP 410)")
            return subprocess.CompletedProcess(cmd, 0, line + "\n", "")

        with patch.object(sweep, "run", side_effect=fake_run):
            hits = sweep.scan_issues(repo, ["Kari Østby"], "NO", [])

        self.assertEqual([(h["entity"], h["where"]) for h in hits], [("watchlist", "issue #3")])

    def test_failed_gist_clone_is_reported_and_other_gists_still_scan(self):
        listing = "\n".join(json.dumps({"id": i, "public": True, "desc": None, "pull": None})
                            for i in ("g1", "g2"))

        def fake_run(cmd, **_kwargs):
            if cmd[:3] == ["gh", "api", "--paginate"]:
                return subprocess.CompletedProcess(cmd, 0, listing, "")
            if cmd[2] == "/gists/g1":
                raise RuntimeError("boom")
            return subprocess.CompletedProcess(cmd, 0, "Kari Østby\n", "")

        errors = []
        with patch.object(sweep, "run", side_effect=fake_run), patch.object(
            sweep, "_clone_gist", return_value=None
        ):
            findings = sweep.scan_gists(["Kari Østby"], "NO", [], None, None, errors)

        self.assertEqual([f["id"] for f in findings], ["g2"])
        self.assertEqual(len(errors), 3)
        self.assertTrue(any("g1" in e and "boom" in e for e in errors))
        self.assertTrue(any("g2" in e and "current revision" in e for e in errors))

    def test_wiki_that_does_not_exist_yet_is_not_an_error(self):
        repo = {"name": "fixture", "nameWithOwner": "owner/fixture", "hasWikiEnabled": True}
        missing = subprocess.CompletedProcess([], 128, "", "remote: Repository not found.")
        with tempfile.TemporaryDirectory() as td, patch.object(
            sweep, "WORK", Path(td)
        ), patch.object(sweep.subprocess, "run", return_value=missing):
            self.assertIsNone(sweep.scan_wiki(repo, None, [], None, "NO", [], False))


class ReportTests(unittest.TestCase):
    META = {"when": "now", "user": "u", "terms": 1, "presidio": False}

    def test_coverage_section_lists_gaps_for_clean_repos_and_notes(self):
        result = sweep.empty_result({"name": "R", "isPrivate": True})
        result["stats"]["submodules"] = 2
        meta = {**self.META, "notes": ["3 forks were skipped"]}

        report = render_md([result], meta)

        self.assertIn("## Coverage", report)
        self.assertIn("3 forks were skipped", report)
        self.assertIn("2 submodule(s) not scanned", report)
        self.assertIn("UTF-16", report)

    def test_messages_and_issues_are_masked_in_json_and_markdown(self):
        result = sweep.empty_result({"name": "R", "isPrivate": True})
        result["messages"] = [{"entity": "NATIONAL_ID", "value": "15108695088",
                               "where": "commit abc1234"}]
        result["issues"] = [{"entity": "CREDIT_CARD", "value": "4111111111111111",
                             "where": "issue #1"}]
        result["watchlist_history"] = [{"term": "t", "Line": "card=4111111111111111"}]

        report = render_md([result], self.META)
        dumped = json.dumps(sweep.redact_results([result], raw=False))

        for text in (report, dumped):
            self.assertNotIn("15108695088", text)
            self.assertNotIn("4111111111111111", text)
        self.assertIn("commit abc1234", report)
        self.assertEqual(sweep.finding_count(result), 3)


if __name__ == "__main__":
    unittest.main()
