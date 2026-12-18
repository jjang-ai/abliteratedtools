# Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
# Proprietary — All Rights Reserved. See LICENSE for terms.

import plistlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from abliterated_tools.cli import (  # noqa: E402
    APP_BUNDLE_NAME,
    cmd_launch,
    compare_semver,
    find_installed_app,
    install_macos,
    is_safe_download_url,
    main,
    read_installed_app_version,
    sha256_file,
)


class TestAbliteratedCli(unittest.TestCase):
    def test_safe_download_url_allowlist(self) -> None:
        self.assertTrue(is_safe_download_url("https://abliterated.tools/version.json", allow_github=False))
        self.assertTrue(
            is_safe_download_url(
                "https://abliterated.tools/downloads/abliterated.tools-0.1.0-arm64.dmg",
                allow_github=False,
            )
        )
        self.assertTrue(
            is_safe_download_url("https://github.com/jjang-ai/abliteratedtools/releases/download/v0.1.0/a.dmg")
        )
        self.assertFalse(
            is_safe_download_url(
                "https://github.com/jjang-ai/abliteratedtools/releases/download/v0.1.0/a.dmg",
                allow_github=False,
            )
        )
        self.assertFalse(is_safe_download_url("http://abliterated.tools/version.json"))
        self.assertFalse(is_safe_download_url("https://evil.example/version.json"))
        self.assertFalse(is_safe_download_url("https://github.com/other/repo/releases/latest"))
        self.assertFalse(
            is_safe_download_url("https://github.com/jjang-ai/abliteratedtools/releases/../../evil")
        )
        self.assertFalse(is_safe_download_url("https://abliterated.tools/downloads/../../etc/passwd"))
        self.assertFalse(is_safe_download_url("https://user@abliterated.tools/version.json"))
        self.assertFalse(is_safe_download_url("https://abliterated.tools:8443/version.json"))
        self.assertFalse(is_safe_download_url("https://abliterated.tools:99999/version.json"))
        self.assertFalse(is_safe_download_url("https://abliterated.tools:abc/version.json"))
        self.assertFalse(is_safe_download_url("https://abliterated.tools/version.json\x7f"))
        self.assertFalse(is_safe_download_url("https://abliterated.tools/version\u202e.json"))

    def test_sha256_file(self) -> None:
        p = Path(__file__).resolve()
        digest = sha256_file(p)
        self.assertEqual(len(digest), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in digest))

    def test_compare_semver_precedence(self) -> None:
        self.assertEqual(compare_semver("0.1.0", "0.1.0"), 0)
        self.assertEqual(compare_semver("v0.1.0", "0.1.0"), 0)
        self.assertEqual(compare_semver("0.1.0", "0.2.0"), -1)
        self.assertEqual(compare_semver("0.2.0", "0.1.9"), 1)
        self.assertEqual(compare_semver("0.2.0-beta.1", "0.2.0"), -1)
        self.assertEqual(compare_semver("0.2.0-beta.2", "0.2.0-beta.10"), -1)

    def test_workspace_path_shorthand_dispatch(self) -> None:
        with mock.patch("abliterated_tools.cli.cmd_launch", return_value=0) as launch_mock:
            self.assertEqual(main(["."]), 0)
            launch_mock.assert_called_once_with(".")

        with mock.patch("abliterated_tools.cli.cmd_launch", return_value=0) as launch_mock:
            self.assertEqual(main(["/tmp/example-workspace"]), 0)
            launch_mock.assert_called_once_with("/tmp/example-workspace")

        with mock.patch("abliterated_tools.cli.cmd_launch", return_value=0) as launch_mock:
            self.assertEqual(main([]), 0)
            launch_mock.assert_called_once_with(None)

    def test_cmd_launch_passes_args_workspace_and_guards_non_macos(self) -> None:
        with mock.patch("abliterated_tools.cli.platform.system", return_value="Linux"):
            with self.assertRaisesRegex(RuntimeError, "macOS Apple Silicon"):
                cmd_launch(".")

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            fake_app = Path("/Applications") / APP_BUNDLE_NAME
            with (
                mock.patch("abliterated_tools.cli.platform.system", return_value="Darwin"),
                mock.patch("abliterated_tools.cli.find_installed_app", return_value=fake_app),
                mock.patch("abliterated_tools.cli.subprocess.run") as run_mock,
            ):
                rc = cmd_launch(str(ws))
                self.assertEqual(rc, 0)
                run_mock.assert_called_once_with(
                    ["/usr/bin/open", "-a", str(fake_app), str(ws.resolve())],
                    check=True,
                )

                # Regular file path normalizes to its parent directory for LaunchServices public.folder
                sample_file = ws / "README.md"
                sample_file.write_text("# demo\n", encoding="utf-8")
                run_mock.reset_mock()
                rc_file = cmd_launch(str(sample_file))
                self.assertEqual(rc_file, 0)
                run_mock.assert_called_once_with(
                    ["/usr/bin/open", "-a", str(fake_app), str(ws.resolve())],
                    check=True,
                )

    def test_find_installed_app_prefers_higher_semver_across_applications_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            user_app = fake_home / "Applications" / APP_BUNDLE_NAME
            sys_app = root / "sys_apps" / APP_BUNDLE_NAME
            for app_dir, ver in ((user_app, "0.2.0"), (sys_app, "0.1.0")):
                contents = app_dir / "Contents"
                contents.mkdir(parents=True)
                with (contents / "Info.plist").open("wb") as f:
                    plistlib.dump({"CFBundleShortVersionString": ver}, f)

            real_path_cls = Path

            def fake_path(arg: str = ".") -> Path:
                if arg == "/Applications":
                    return sys_app.parent
                return real_path_cls(arg)

            with (
                mock.patch("abliterated_tools.cli.Path.home", return_value=fake_home),
                mock.patch("abliterated_tools.cli.Path", side_effect=fake_path) as mocked_path,
            ):
                mocked_path.home = mock.Mock(return_value=fake_home)
                chosen = find_installed_app()
                self.assertEqual(chosen, user_app)

    def test_read_installed_app_version_and_up_to_date_skip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / APP_BUNDLE_NAME
            contents = app_dir / "Contents"
            contents.mkdir(parents=True)
            with (contents / "Info.plist").open("wb") as f:
                plistlib.dump({"CFBundleShortVersionString": "0.1.0"}, f)
            self.assertEqual(read_installed_app_version(app_dir), "0.1.0")

            manifest = {
                "version": "0.1.0",
                "macosDmgUrl": "https://abliterated.tools/downloads/abliterated.tools-0.1.0-arm64.dmg",
                "sha256": "a" * 64,
            }
            with (
                mock.patch("abliterated_tools.cli.platform.system", return_value="Darwin"),
                mock.patch("abliterated_tools.cli.platform.machine", return_value="arm64"),
                mock.patch("abliterated_tools.cli.fetch_manifest", return_value=manifest),
                mock.patch("abliterated_tools.cli.download_verified_dmg") as dl_mock,
            ):
                installed = install_macos(Path(tmp), force=False)
                self.assertEqual(installed, app_dir)
                dl_mock.assert_not_called()

    def test_check_beta_prints_beta_url_and_sha_and_upgrade_subcommand(self) -> None:
        import io
        from contextlib import redirect_stdout
        from abliterated_tools.cli import cmd_check

        manifest = {
            "version": "0.1.0",
            "publishedAt": "2026-12-16",
            "macosDmgUrl": "https://abliterated.tools/downloads/abliterated.tools-0.1.0-arm64.dmg",
            "sha256": "1" * 64,
            "beta": {
                "version": "0.1.1-beta.5",
                "publishedAt": "2026-12-17",
                "macosArm64DmgUrl": "https://abliterated.tools/downloads/abliterated.tools-0.1.1-beta.5-arm64.dmg",
                "macosArm64Sha256": "b" * 64,
            },
        }
        buf = io.StringIO()
        with (
            mock.patch("abliterated_tools.cli.fetch_manifest", return_value=manifest),
            mock.patch("abliterated_tools.cli.find_installed_app", return_value=None),
            redirect_stdout(buf),
        ):
            self.assertEqual(cmd_check(include_beta=True), 0)
        out = buf.getvalue()
        self.assertIn("abliterated.tools-0.1.1-beta.5-arm64.dmg", out)
        self.assertIn("b" * 64, out)
        self.assertNotIn("1" * 64, out)

        with mock.patch("abliterated_tools.cli.install_macos") as inst_mock:
            self.assertEqual(main(["upgrade", "--beta"]), 0)
            inst_mock.assert_called_once_with(None, force=False, beta=True)

    def test_explicit_dir_install_does_not_skip_when_other_copy_exists(self) -> None:
        manifest = {
            "version": "0.1.0",
            "macosArm64DmgUrl": "https://abliterated.tools/downloads/abliterated.tools-0.1.0-arm64.dmg",
            "macosArm64Sha256": "a" * 64,
        }
        with tempfile.TemporaryDirectory() as other_tmp, tempfile.TemporaryDirectory() as custom_dir:
            other_app = Path(other_tmp) / "abliterated.tools.app"
            (other_app / "Contents").mkdir(parents=True)
            with (other_app / "Contents" / "Info.plist").open("wb") as fh:
                plistlib.dump({"CFBundleShortVersionString": "0.1.0"}, fh)

            with (
                mock.patch("abliterated_tools.cli.platform.system", return_value="Darwin"),
                mock.patch("abliterated_tools.cli._is_apple_silicon", return_value=True),
                mock.patch("abliterated_tools.cli.fetch_manifest", return_value=manifest),
                mock.patch("abliterated_tools.cli.find_installed_app", return_value=other_app),
                mock.patch(
                    "abliterated_tools.cli.download_verified_dmg",
                    side_effect=RuntimeError("reached_download"),
                ) as dl_mock,
            ):
                with self.assertRaisesRegex(RuntimeError, "reached_download"):
                    install_macos(Path(custom_dir), force=False)
                dl_mock.assert_called_once()


if __name__ == "__main__":
    unittest.main()
