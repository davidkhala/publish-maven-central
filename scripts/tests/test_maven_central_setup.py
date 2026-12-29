import http.server
import json
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import maven_central_setup as mcs


SAMPLE_XML = """
<server>
    <id>${server}</id>
    <username>TESTUSER</username>
    <password>TESTPASS123</password>
</server>
"""


class _MockHKPHandler(http.server.BaseHTTPRequestHandler):
    stored_key: str | None = None

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/pks/add":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        from urllib.parse import parse_qs

        params = parse_qs(body)
        keytext = params.get("keytext", [""])[0]
        if "BEGIN PGP PUBLIC KEY BLOCK" not in keytext:
            self.send_response(400)
            self.end_headers()
            return
        type(self).stored_key = keytext
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OK")

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/pks/lookup") and type(self).stored_key:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(type(self).stored_key.encode("utf-8"))
            return
        self.send_response(404)
        self.end_headers()


class TestMavenCentralSetup(unittest.TestCase):
    def test_parse_server_xml_valid(self) -> None:
        username, password = mcs.parse_server_xml(SAMPLE_XML)
        self.assertEqual(username, "TESTUSER")
        self.assertEqual(password, "TESTPASS123")

    def test_parse_server_xml_invalid(self) -> None:
        with self.assertRaises(ValueError):
            mcs.parse_server_xml("")
        with self.assertRaises(ValueError):
            mcs.parse_server_xml("<server><username>only</username></server>")
        with self.assertRaises(ValueError):
            mcs.parse_server_xml("<not_server><username>a</username><password>b</password></not_server>")
        with self.assertRaises(ValueError):
            mcs.parse_server_xml("<server><username>a</username>")

    def test_gpg_keygen_and_reuse(self) -> None:
        generated = mcs.generate_gpg_key(
            name="Test User",
            email="test@example.com",
            passphrase="secret-passphrase",
            key_size=2048,
        )
        self.assertEqual(len(generated["key_id"]), 8)
        self.assertEqual(len(generated["fingerprint"]), 40)
        self.assertTrue(generated["fingerprint"].endswith(generated["key_id"]))
        self.assertIn("BEGIN PGP PRIVATE KEY BLOCK", generated["private_key"])
        self.assertIn("BEGIN PGP PUBLIC KEY BLOCK", generated["public_key"])

        reloaded = mcs.load_existing_gpg_key(generated["private_key"], "secret-passphrase")
        self.assertEqual(reloaded["fingerprint"], generated["fingerprint"])
        self.assertEqual(reloaded["key_id"], generated["key_id"])
        self.assertEqual(reloaded["name"], "Test User")
        self.assertEqual(reloaded["email"], "test@example.com")

        with self.assertRaises(ValueError):
            mcs.load_existing_gpg_key(generated["private_key"], "wrong-passphrase")

        with self.assertRaises(ValueError):
            mcs.load_existing_gpg_key(generated["public_key"], "secret-passphrase")

    def test_vault_roundtrip_and_permissions(self) -> None:
        payload = {"central_portal": {"username": "u", "password": "p"}, "gpg": {"key_id": "12345678"}}
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "sub" / "test.vault.enc"
            mcs.save_vault(vault_path, payload, "master-pw")
            loaded = mcs.load_vault(vault_path, "master-pw")
            self.assertEqual(loaded, payload)
            if os.name == "posix":
                self.assertEqual(vault_path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(ValueError):
                mcs.load_vault(vault_path, "wrong-master-pw")

    def test_hkp_upload_and_lookup(self) -> None:
        _MockHKPHandler.stored_key = None
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _MockHKPHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base_url = f"http://127.0.0.1:{port}"
            self.assertFalse(mcs.check_public_key_hkp("12345678", keyserver=base_url))
            armored = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----"
            mcs.upload_public_key_hkp(armored, keyserver=base_url)
            self.assertTrue(mcs.check_public_key_hkp("12345678", keyserver=base_url))
        finally:
            server.shutdown()
            server.server_close()

    def test_parse_git_remote(self) -> None:
        self.assertEqual(
            mcs.parse_git_remote("git@github.com:davidkhala/java-common.git"),
            ("github.com", "davidkhala", "java-common"),
        )
        self.assertEqual(
            mcs.parse_git_remote("https://github.com/davidkhala/java-common.git"),
            ("github.com", "davidkhala", "java-common"),
        )
        self.assertEqual(
            mcs.parse_git_remote("ssh://git@github.ibm.com/org/repo.git"),
            ("github.ibm.com", "org", "repo"),
        )

    def test_set_github_secrets_via_gh_mocked(self) -> None:
        secrets_map = {
            "MAVEN_CENTRAL_USERNAME": "u",
            "MAVEN_CENTRAL_PASSWORD": "p",
            "SIGNING_IN_MEMORY_KEY": "line1\nline2",
            "SIGNING_IN_MEMORY_KEY_ID": "12345678",
            "SIGNING_IN_MEMORY_KEY_PASSWORD": "pw",
        }
        dry_cmds = mcs.set_github_secrets_via_gh(
            secrets_map,
            repo="davidkhala/java-common",
            host="github.com",
            dry_run=True,
        )
        self.assertEqual(len(dry_cmds), 5)
        self.assertEqual(dry_cmds[0], ["gh", "secret", "set", "MAVEN_CENTRAL_USERNAME", "--repo", "https://github.com/davidkhala/java-common"])

        calls = []

        def fake_run(cmd, input=None, text=None, capture_output=None, env=None):
            calls.append((cmd, input, env.get("GH_HOST")))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch("shutil.which", return_value="/usr/local/bin/gh"), mock.patch("subprocess.run", side_effect=fake_run):
            mcs.set_github_secrets_via_gh(
                secrets_map,
                org="my-org",
                host="github.com",
                visibility="private",
                env_name="prod",
            )
        self.assertEqual(len(calls), 5)
        self.assertEqual(calls[2][1], "line1\nline2")
        self.assertEqual(calls[0][2], "github.com")
        self.assertIn("--org", calls[0][0])
        self.assertIn("--env", calls[0][0])

    def test_merge_gradle_properties(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gp = Path(tmp) / "gradle.properties"
            gp.write_text("# existing comment\norg.gradle.jvmargs=-Xmx2g\nmavenCentralUsername=old\n", encoding="utf-8")
            fake_multiline = "line1\nline2\\with_slash\nline3"
            mcs.merge_gradle_properties(
                gp,
                {
                    "mavenCentralUsername": "newuser",
                    "signingInMemoryKey": fake_multiline,
                },
            )
            content = gp.read_text(encoding="utf-8")
            self.assertIn("# existing comment", content)
            self.assertIn("org.gradle.jvmargs=-Xmx2g", content)
            self.assertIn("mavenCentralUsername=newuser", content)
            self.assertIn("signingInMemoryKey=line1\\nline2\\\\with_slash\\nline3", content)

    def test_discover_gradle_files_and_patch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sub").mkdir()
            (root / "build").mkdir()
            (root / ".gradle").mkdir()
            (root / "build.gradle").write_text("apply plugin: 'java-library'\n", encoding="utf-8")
            (root / "sub" / "build.gradle").write_text(
                "plugins {\n    id 'java'\n    id 'java-library'\n}\n\ngroup = 'org.davidkhala'\nversion = '0.0.0'\n\ndependencies {\n    testImplementation 'junit:junit:4.13.2'\n}\n",
                encoding="utf-8",
            )
            (root / "build" / "build.gradle").write_text("// ignored\n", encoding="utf-8")
            (root / ".gradle" / "build.gradle").write_text("// ignored\n", encoding="utf-8")

            found = mcs.discover_gradle_files(root)
            self.assertEqual(found, [root / "build.gradle", root / "sub" / "build.gradle"])

            # Patch realistic sub/build.gradle preserving group and dependencies
            sub_orig = (root / "sub" / "build.gradle").read_text(encoding="utf-8")
            patched, changes = mcs.patch_build_gradle(
                sub_orig,
                group=None,
                default_group="io.github.davidkhala",
                repo_url="https://github.com/davidkhala/java-common",
                author_id="davidkhala",
                author_name="David Liu",
                inception_year="2026",
            )
            self.assertTrue(changes)
            self.assertIn("id 'com.vanniktech.maven.publish' version '0.37.0'", patched)
            self.assertIn("group = 'org.davidkhala'", patched)
            self.assertIn("version = findProperty('releaseVersion') ?: '0.0.0'", patched)
            self.assertIn("testImplementation 'junit:junit:4.13.2'", patched)
            self.assertIn("mavenPublishing {", patched)

            # Idempotency check
            patched_again, changes_again = mcs.patch_build_gradle(
                patched,
                group=None,
                default_group="io.github.davidkhala",
                repo_url="https://github.com/davidkhala/java-common",
                author_id="davidkhala",
                author_name="David Liu",
                inception_year="2026",
            )
            self.assertEqual(patched_again, patched)
            self.assertEqual(changes_again, [])

            # Explicit group override + no plugins block
            root_orig = (root / "build.gradle").read_text(encoding="utf-8")
            root_patched, root_changes = mcs.patch_build_gradle(
                root_orig,
                group="io.github.custom",
                default_group="io.github.davidkhala",
                repo_url="https://github.com/davidkhala/java-common",
                author_id="davidkhala",
                author_name="David Liu",
                inception_year="2026",
            )
            self.assertTrue(root_changes)
            self.assertIn("group = 'io.github.custom'", root_patched)
            self.assertIn("id 'com.vanniktech.maven.publish' version '0.37.0'", root_patched)
            self.assertIn("apply plugin: 'java-library'", root_patched)

    def test_cli_end_to_end_init_inspect_apply(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            xml_file = tmp_dir / "token.xml"
            xml_file.write_text(SAMPLE_XML, encoding="utf-8")
            vault_file = tmp_dir / "vault.enc"
            gradle_file = tmp_dir / "build.gradle"
            gradle_file.write_text("plugins {\n    id 'java-library'\n}\n\ngroup = 'org.davidkhala'\nversion = '0.0.0'\n", encoding="utf-8")
            gp_file = tmp_dir / "gradle.properties"
            wf_file = tmp_dir / ".github" / "workflows" / "maven-central-release.yml"

            rc = mcs.main([
                "init",
                "--vault", str(vault_file),
                "--vault-password", "vault-pw",
                "--token-xml", str(xml_file),
                "--name", "CLI Tester",
                "--email", "cli@example.com",
                "--key-size", "2048",
                "--skip-upload",
            ])
            self.assertEqual(rc, 0)
            self.assertTrue(vault_file.exists())

            rc_inspect = mcs.main([
                "inspect",
                "--vault", str(vault_file),
                "--vault-password", "vault-pw",
            ])
            self.assertEqual(rc_inspect, 0)

            rc_apply_dry = mcs.main([
                "apply",
                "--vault", str(vault_file),
                "--vault-password", "vault-pw",
                "--repo", "davidkhala/java-common",
                "--dry-run",
                "--local-credentials-cache",
                "--gradle-properties-path", str(gp_file),
                "--setup-gradle",
                "--gradle-file", str(gradle_file),
                "--setup-workflow",
                "--workflow-path", str(wf_file),
                "--yes",
            ])
            self.assertEqual(rc_apply_dry, 0)
            self.assertFalse(gp_file.exists())
            self.assertFalse(wf_file.exists())

            rc_apply_write = mcs.main([
                "apply",
                "--vault", str(vault_file),
                "--vault-password", "vault-pw",
                "--skip-secrets",
                "--local-credentials-cache",
                "--gradle-properties-path", str(gp_file),
                "--setup-gradle",
                "--gradle-file", str(gradle_file),
                "--setup-workflow",
                "--workflow-path", str(wf_file),
                "--yes",
            ])
            self.assertEqual(rc_apply_write, 0)
            self.assertTrue(gp_file.is_file())
            self.assertIn("mavenCentralUsername=TESTUSER", gp_file.read_text(encoding="utf-8"))
            self.assertIn("mavenPublishing {", gradle_file.read_text(encoding="utf-8"))
            self.assertTrue(wf_file.is_file())
            wf_text = wf_file.read_text(encoding="utf-8")
            self.assertIn("davidkhala/setup-gradle@main", wf_text)
            self.assertIn("davidkhala/publish-maven-central@main", wf_text)


if __name__ == "__main__":
    unittest.main()
