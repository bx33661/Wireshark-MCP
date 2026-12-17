"""Tests for the wireshark-mcp auto-configuration installer."""

import json
import os
from unittest.mock import patch

import pytest

from wireshark_mcp.installer import (
    SERVER_NAME,
    _collect_python_env,
    _get_client_configs,
    _get_linux_config_home,
    _get_mcp_servers_dict,
    _get_python_executable,
    _iter_wireshark_search_dirs,
    _join_path,
    _read_json_config,
    _render_codex_toml_block,
    _write_json_config,
    generate_mcp_config,
    get_client_configs,
    install_mcp_servers,
    print_client_targets,
    print_install_doctor,
    print_mcp_config,
)
from wireshark_mcp.installer._doctor import _build_doctor_payload, _windows_npcap_warning


class TestPythonEnvDetection:
    """Tests for smart Python environment detection."""

    def test_get_python_executable_returns_string(self):
        result = _get_python_executable()
        assert isinstance(result, str)
        assert len(result) > 0

    def test_get_python_executable_in_venv(self, tmp_path, monkeypatch):
        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.platform", "linux")
        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.prefix", "base")
        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.base_prefix", "base")
        venv_dir = tmp_path / "venv"
        bin_dir = venv_dir / "bin"
        bin_dir.mkdir(parents=True)
        python_path = bin_dir / "python3"
        python_path.write_text("")
        monkeypatch.setenv("VIRTUAL_ENV", str(venv_dir))
        assert _get_python_executable() == str(python_path)

    def test_collect_python_env_empty(self, monkeypatch):
        for var in ("PYTHONHOME", "PYTHONPATH", "VIRTUAL_ENV", "PYTHONUSERBASE", "PYTHONPLATLIBDIR"):
            monkeypatch.delenv(var, raising=False)
        env = _collect_python_env()
        # Might still have safe flags from the test env, just check type
        assert isinstance(env, dict)

    def test_collect_python_env_forwards_matching_virtual_env(self, tmp_path, monkeypatch):
        venv_dir = tmp_path / "venv"
        venv_dir.mkdir()
        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.prefix", str(venv_dir))
        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.base_prefix", "/base")
        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.executable", str(venv_dir / "bin" / "python3"))
        (venv_dir / "bin").mkdir()
        (venv_dir / "bin" / "python3").write_text("", encoding="utf-8")
        monkeypatch.setenv("VIRTUAL_ENV", str(venv_dir))
        env = _collect_python_env()
        assert env.get("VIRTUAL_ENV") == str(venv_dir)

    def test_collect_python_env_isolates_foreign_shell_vars_in_venv(self, tmp_path, monkeypatch):
        actual_venv = tmp_path / "actual-venv"
        (actual_venv / "bin").mkdir(parents=True)
        exe = actual_venv / "bin" / "python3"
        exe.write_text("", encoding="utf-8")
        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.prefix", str(actual_venv))
        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.base_prefix", "/base")
        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.executable", str(exe))
        monkeypatch.setenv("VIRTUAL_ENV", "/foreign/venv")
        monkeypatch.setenv("PYTHONHOME", "/foreign/pyhome")
        monkeypatch.setenv("PYTHONPATH", "/foreign/pythonpath")
        monkeypatch.setenv("PYTHONUSERBASE", "/foreign/userbase")

        env = _collect_python_env()
        assert "VIRTUAL_ENV" not in env
        assert "PYTHONHOME" not in env
        assert "PYTHONPATH" not in env
        assert "PYTHONUSERBASE" not in env


class TestGenerateMcpConfig:
    """Tests for generate_mcp_config."""

    def test_returns_dict_with_command(self):
        config = generate_mcp_config()
        assert "command" in config
        assert isinstance(config.get("args", []), list)

    def test_command_is_valid(self):
        config = generate_mcp_config()
        # Should either be the script path or a python executable
        assert len(config["command"]) > 0

    def test_non_windows_uses_python_module_entrypoint(self, monkeypatch):
        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.platform", "darwin")
        monkeypatch.setattr("wireshark_mcp.installer._config_gen._get_python_executable", lambda: "/venv/bin/python3")
        monkeypatch.setenv("PATH", "/opt/homebrew/bin:/usr/bin")
        monkeypatch.setattr(
            "wireshark_mcp.installer._detection._detect_wireshark_tool_paths",
            lambda: {
                "WIRESHARK_MCP_TSHARK_PATH": "/Applications/Wireshark.app/Contents/MacOS/tshark",
                "WIRESHARK_MCP_CAPINFOS_PATH": None,
                "WIRESHARK_MCP_MERGECAP_PATH": None,
                "WIRESHARK_MCP_EDITCAP_PATH": None,
                "WIRESHARK_MCP_DUMPCAP_PATH": "/Applications/Wireshark.app/Contents/MacOS/dumpcap",
                "WIRESHARK_MCP_TEXT2PCAP_PATH": None,
            },
        )
        config = generate_mcp_config()
        assert config["command"] == "/venv/bin/python3"
        assert config["args"] == ["-u", "-m", "wireshark_mcp.server"]
        assert config["env"]["PYTHONUNBUFFERED"] == "1"
        assert config["env"]["PYTHONIOENCODING"] == "utf-8"
        assert config["env"]["PATH"] == "/opt/homebrew/bin:/usr/bin"
        assert config["env"]["WIRESHARK_MCP_TSHARK_PATH"] == "/Applications/Wireshark.app/Contents/MacOS/tshark"
        assert config["env"]["WIRESHARK_MCP_DUMPCAP_PATH"] == "/Applications/Wireshark.app/Contents/MacOS/dumpcap"

    def test_windows_stdio_uses_unbuffered_python(self, monkeypatch):
        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.platform", "win32")
        monkeypatch.setattr(
            "wireshark_mcp.installer._config_gen._get_python_executable", lambda: r"C:\\Python\\python.exe"
        )
        config = generate_mcp_config()
        assert config["command"] == r"C:\\Python\\python.exe"
        assert config["args"] == ["-u", "-m", "wireshark_mcp.server"]
        assert config["env"]["PYTHONUNBUFFERED"] == "1"
        assert config["env"]["PYTHONIOENCODING"] == "utf-8"

    def test_print_mcp_config_supports_codex_toml(self, capsys):
        print_mcp_config(output_format="codex-toml")
        output = capsys.readouterr().out
        assert f"[mcp_servers.{SERVER_NAME}]" in output
        assert 'args = ["-u", "-m", "wireshark_mcp.server"]' in output


class TestReadWriteJsonConfig:
    """Tests for low-level JSON config helpers."""

    def test_read_missing_file(self, tmp_path):
        result = _read_json_config(str(tmp_path / "nonexistent.json"))
        assert result == {}

    def test_read_empty_file(self, tmp_path):
        f = tmp_path / "empty.json"
        f.write_text("")
        assert _read_json_config(str(f)) == {}

    def test_read_valid_json(self, tmp_path):
        f = tmp_path / "valid.json"
        f.write_text('{"foo": "bar"}')
        assert _read_json_config(str(f)) == {"foo": "bar"}

    def test_read_windows_utf8_bom_json(self, tmp_path):
        f = tmp_path / "bom.json"
        f.write_bytes(b'\xef\xbb\xbf{"foo": "bar"}')
        assert _read_json_config(str(f), strict=True) == {"foo": "bar"}

    def test_read_invalid_json(self, tmp_path):
        f = tmp_path / "bad.json"
        f.write_text("{bad json}")
        assert _read_json_config(str(f)) == {}

    def test_strict_read_refuses_invalid_json(self, tmp_path):
        f = tmp_path / "bad.json"
        f.write_text("{bad json}")
        with pytest.raises(ValueError, match="malformed JSON"):
            _read_json_config(str(f), strict=True)

    def test_strict_read_refuses_non_object_json(self, tmp_path):
        f = tmp_path / "list.json"
        f.write_text("[]")
        with pytest.raises(ValueError, match="non-object JSON"):
            _read_json_config(str(f), strict=True)

    def test_write_creates_file(self, tmp_path):
        path = str(tmp_path / "out.json")
        _write_json_config(path, {"hello": "world"})
        assert os.path.exists(path)
        with open(path) as f:
            data = json.load(f)
        assert data == {"hello": "world"}

    def test_write_overwrites_existing(self, tmp_path):
        path = str(tmp_path / "out.json")
        _write_json_config(path, {"a": 1})
        _write_json_config(path, {"b": 2})
        with open(path) as f:
            data = json.load(f)
        assert data == {"b": 2}


class TestGetMcpServersDict:
    """Tests for the JSON nesting helper."""

    def test_standard_client_uses_mcpServers(self):
        config: dict = {}
        servers = _get_mcp_servers_dict(config, "Claude")
        assert "mcpServers" in config
        assert servers is config["mcpServers"]

    def test_vscode_uses_mcp_servers(self):
        config: dict = {}
        servers = _get_mcp_servers_dict(config, "VS Code")
        assert config == {"mcp": {"servers": {}}}
        assert servers is config["mcp"]["servers"]

    def test_vscode_insiders(self):
        config: dict = {}
        _get_mcp_servers_dict(config, "VS Code Insiders")
        assert "mcp" in config
        assert "servers" in config["mcp"]

    def test_preserves_existing_config(self):
        config = {"mcpServers": {"other-mcp": {"command": "other"}}}
        servers = _get_mcp_servers_dict(config, "Cursor")
        assert "other-mcp" in servers


class TestInstallMcpServers:
    """Integration tests for install/uninstall using fake client directories."""

    def _make_fake_clients(self, tmp_path):
        """Create fake client config directories and patch _get_client_configs."""
        claude_dir = tmp_path / "claude"
        claude_dir.mkdir()
        cursor_dir = tmp_path / "cursor"
        cursor_dir.mkdir()
        vscode_dir = tmp_path / "vscode"
        vscode_dir.mkdir()
        missing_dir = tmp_path / "missing"  # intentionally not created

        fake_configs = {
            "Claude": (str(claude_dir), "claude_desktop_config.json"),
            "Cursor": (str(cursor_dir), "mcp.json"),
            "VS Code": (str(vscode_dir), "settings.json"),
            "Missing Client": (str(missing_dir), "config.json"),
        }
        return fake_configs

    def test_install_creates_configs(self, tmp_path):
        fake = self._make_fake_clients(tmp_path)
        with patch("wireshark_mcp.installer._clients._get_client_configs", return_value=fake):
            count = install_mcp_servers(uninstall=False)

        # 3 clients installed (Missing Client skipped)
        assert count == 3

        # Claude — standard mcpServers
        claude_cfg = json.loads((tmp_path / "claude" / "claude_desktop_config.json").read_text())
        assert SERVER_NAME in claude_cfg["mcpServers"]

        # VS Code — nested mcp.servers
        vscode_cfg = json.loads((tmp_path / "vscode" / "settings.json").read_text())
        assert SERVER_NAME in vscode_cfg["mcp"]["servers"]

    def test_install_preserves_existing_settings(self, tmp_path):
        fake = self._make_fake_clients(tmp_path)

        # Pre-populate Cursor config
        cursor_cfg = {"mcpServers": {"existing-mcp": {"command": "existing"}}}
        (tmp_path / "cursor" / "mcp.json").write_text(json.dumps(cursor_cfg))

        with patch("wireshark_mcp.installer._clients._get_client_configs", return_value=fake):
            install_mcp_servers(uninstall=False)

        result = json.loads((tmp_path / "cursor" / "mcp.json").read_text())
        assert "existing-mcp" in result["mcpServers"]
        assert SERVER_NAME in result["mcpServers"]

    def test_install_does_not_overwrite_malformed_json(self, tmp_path, capsys):
        cursor_dir = tmp_path / "cursor"
        cursor_dir.mkdir()
        config_path = cursor_dir / "mcp.json"
        original = "{ malformed user config"
        config_path.write_text(original, encoding="utf-8")
        fake = {"Cursor": (str(cursor_dir), "mcp.json")}

        with patch("wireshark_mcp.installer._clients._get_client_configs", return_value=fake):
            count = install_mcp_servers(uninstall=False)

        assert count == 0
        assert config_path.read_text(encoding="utf-8") == original
        assert "malformed JSON" in capsys.readouterr().out

    def test_uninstall_removes_entry(self, tmp_path):
        fake = self._make_fake_clients(tmp_path)

        # Install first
        with patch("wireshark_mcp.installer._clients._get_client_configs", return_value=fake):
            install_mcp_servers(uninstall=False)
            count = install_mcp_servers(uninstall=True)

        assert count == 3

        claude_cfg = json.loads((tmp_path / "claude" / "claude_desktop_config.json").read_text())
        assert SERVER_NAME not in claude_cfg.get("mcpServers", {})

    def test_uninstall_skips_not_installed(self, tmp_path):
        fake = self._make_fake_clients(tmp_path)

        # Don't install anything, just try to uninstall
        with patch("wireshark_mcp.installer._clients._get_client_configs", return_value=fake):
            count = install_mcp_servers(uninstall=True)

        assert count == 0

    def test_skips_missing_directories(self, tmp_path, capsys):
        fake = {
            "Nonexistent": (str(tmp_path / "does_not_exist"), "config.json"),
        }
        with patch("wireshark_mcp.installer._clients._get_client_configs", return_value=fake):
            count = install_mcp_servers(uninstall=False)

        assert count == 0
        output = capsys.readouterr().out
        assert "not found" in output

    def test_install_updates_codex_toml(self, tmp_path):
        codex_dir = tmp_path / "codex"
        codex_dir.mkdir()
        config_path = codex_dir / "config.toml"
        config_path.write_text('[mcp_servers.other]\ncommand = "other"\n', encoding="utf-8")

        fake = {"Codex": (str(codex_dir), "config.toml")}
        with patch("wireshark_mcp.installer._clients._get_client_configs", return_value=fake):
            count = install_mcp_servers(uninstall=False)

        assert count == 1
        content = config_path.read_text(encoding="utf-8")
        assert "[mcp_servers.other]" in content
        assert f"[mcp_servers.{SERVER_NAME}]" in content

    def test_uninstall_removes_codex_toml_block(self, tmp_path):
        codex_dir = tmp_path / "codex"
        codex_dir.mkdir()
        config_path = codex_dir / "config.toml"
        config_path.write_text(_render_codex_toml_block() + "\n", encoding="utf-8")

        fake = {"Codex": (str(codex_dir), "config.toml")}
        with patch("wireshark_mcp.installer._clients._get_client_configs", return_value=fake):
            count = install_mcp_servers(uninstall=True)

        assert count == 1
        assert f"[mcp_servers.{SERVER_NAME}]" not in config_path.read_text(encoding="utf-8")

    def test_install_can_target_selected_clients(self, tmp_path):
        fake = self._make_fake_clients(tmp_path)
        with patch("wireshark_mcp.installer._clients._get_client_configs", return_value=fake):
            count = install_mcp_servers(uninstall=False, selected_clients=["cursor"])

        assert count == 1
        assert not (tmp_path / "claude" / "claude_desktop_config.json").exists()
        assert (tmp_path / "cursor" / "mcp.json").exists()


class TestClientSelection:
    def test_get_client_configs_matches_case_and_punctuation(self):
        fake = {
            "VS Code": ("/tmp/vscode", "settings.json"),
            "Codex": ("/tmp/codex", "config.toml"),
        }
        with patch("wireshark_mcp.installer._clients._get_client_configs", return_value=fake):
            result = get_client_configs(["vs-code", "codex"])

        assert list(result) == ["VS Code", "Codex"]

    def test_get_client_configs_rejects_unknown_clients(self):
        fake = {"Codex": ("/tmp/codex", "config.toml")}
        with patch("wireshark_mcp.installer._clients._get_client_configs", return_value=fake):
            try:
                get_client_configs(["unknown"])
            except ValueError as exc:
                assert "Supported clients: Codex." in str(exc)
            else:
                raise AssertionError("Expected ValueError for unknown client")

    def test_claude_desktop_alias_matches_platforms_with_claude_only(self, monkeypatch):
        for plat in ("darwin", "win32"):
            monkeypatch.setattr("wireshark_mcp.installer._clients.sys.platform", plat)
            assert list(get_client_configs(["claude-desktop"])) == ["Claude"]

        monkeypatch.setattr("wireshark_mcp.installer._clients.sys.platform", "linux")
        with pytest.raises(ValueError, match="Unknown client"):
            get_client_configs(["claude-desktop"])


class TestMachineReadableOutput:
    def test_print_client_targets_supports_json(self, tmp_path, capsys):
        codex_dir = tmp_path / "codex"
        codex_dir.mkdir()
        (codex_dir / "config.toml").write_text(_render_codex_toml_block(), encoding="utf-8")

        fake = {"Codex": (str(codex_dir), "config.toml")}
        with patch("wireshark_mcp.installer._clients._get_client_configs", return_value=fake):
            print_client_targets(output_format="json")

        payload = json.loads(capsys.readouterr().out)
        assert payload["summary"] == {"configured": 1}
        assert payload["clients"][0]["name"] == "Codex"
        assert payload["clients"][0]["status"] == "configured"

    def test_print_install_doctor_supports_json(self, tmp_path, capsys):
        codex_dir = tmp_path / "codex"
        codex_dir.mkdir()
        (codex_dir / "config.toml").write_text(_render_codex_toml_block(), encoding="utf-8")
        fake_clients = {"Codex": (str(codex_dir), "config.toml")}
        fake_tools = {
            "WIRESHARK_MCP_TSHARK_PATH": "/opt/tools/tshark",
            "WIRESHARK_MCP_CAPINFOS_PATH": None,
            "WIRESHARK_MCP_MERGECAP_PATH": None,
            "WIRESHARK_MCP_EDITCAP_PATH": None,
            "WIRESHARK_MCP_DUMPCAP_PATH": None,
            "WIRESHARK_MCP_TEXT2PCAP_PATH": None,
        }

        with (
            patch("wireshark_mcp.installer._clients._get_client_configs", return_value=fake_clients),
            patch("wireshark_mcp.installer._doctor._detect_wireshark_tool_paths", return_value=fake_tools),
            patch("wireshark_mcp.installer._doctor._get_python_executable", return_value="/venv/bin/python3"),
        ):
            print_install_doctor(output_format="json")

        payload = json.loads(capsys.readouterr().out)
        assert payload["python_executable"] == "/venv/bin/python3"
        assert payload["capture_backend"] == "tshark"
        assert payload["wireshark_tools"]["tshark"]["available"] is True
        assert payload["wireshark_tools"]["capinfos"]["available"] is False
        assert payload["client_summary"] == {"configured": 1}

    @pytest.mark.parametrize(("env_value", "expected"), [(None, "dumpcap"), ("tshark", "tshark")])
    def test_doctor_capture_backend_honors_env_override(self, monkeypatch, env_value, expected):
        fake_tools = {
            "WIRESHARK_MCP_TSHARK_PATH": "/opt/tools/tshark",
            "WIRESHARK_MCP_CAPINFOS_PATH": None,
            "WIRESHARK_MCP_MERGECAP_PATH": None,
            "WIRESHARK_MCP_EDITCAP_PATH": None,
            "WIRESHARK_MCP_DUMPCAP_PATH": "/opt/tools/dumpcap",
            "WIRESHARK_MCP_TEXT2PCAP_PATH": None,
        }
        if env_value is None:
            monkeypatch.delenv("WIRESHARK_MCP_CAPTURE_BACKEND", raising=False)
        else:
            monkeypatch.setenv("WIRESHARK_MCP_CAPTURE_BACKEND", env_value)

        with (
            patch("wireshark_mcp.installer._clients._get_client_configs", return_value={}),
            patch("wireshark_mcp.installer._doctor._detect_wireshark_tool_paths", return_value=fake_tools),
        ):
            payload = _build_doctor_payload()

        assert payload["capture_backend"] == expected

    def test_doctor_reports_missing_npcap_from_the_capture_probe(self, monkeypatch):
        monkeypatch.setattr(
            "wireshark_mcp.installer._doctor._windows_npcap_warning",
            lambda _path: "Npcap (wpcap.dll) is not installed, so local network interfaces cannot be captured.",
        )
        fake_tools = {
            "WIRESHARK_MCP_TSHARK_PATH": "/opt/tools/tshark",
            "WIRESHARK_MCP_CAPINFOS_PATH": None,
            "WIRESHARK_MCP_MERGECAP_PATH": None,
            "WIRESHARK_MCP_EDITCAP_PATH": None,
            "WIRESHARK_MCP_DUMPCAP_PATH": "/opt/tools/dumpcap",
            "WIRESHARK_MCP_TEXT2PCAP_PATH": None,
        }
        with (
            patch("wireshark_mcp.installer._clients._get_client_configs", return_value={}),
            patch("wireshark_mcp.installer._doctor._detect_wireshark_tool_paths", return_value=fake_tools),
        ):
            payload = _build_doctor_payload()

        assert any("wpcap.dll" in warning for warning in payload["warnings"])

    def test_windows_npcap_warning_skips_absent_tools(self, monkeypatch, tmp_path):
        monkeypatch.setattr("wireshark_mcp.installer._doctor.sys.platform", "win32")
        assert _windows_npcap_warning(str(tmp_path / "missing-dumpcap.exe")) is None
        monkeypatch.setattr("wireshark_mcp.installer._doctor.sys.platform", "linux")
        assert _windows_npcap_warning(str(tmp_path / "missing-dumpcap.exe")) is None


class TestPlatformConfigs:
    def test_join_path_uses_target_platform_separators(self):
        assert _join_path("/Users/tester", "Library", "Claude", platform="darwin") == "/Users/tester/Library/Claude"
        assert (
            _join_path(r"C:\Users\tester", "AppData", "Roaming", platform="win32") == r"C:\Users\tester\AppData\Roaming"
        )

    def test_linux_config_home_uses_xdg(self, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", "/tmp/xdg-config")
        assert _get_linux_config_home("/home/tester") == "/tmp/xdg-config"

    def test_mac_client_configs_use_application_support(self, monkeypatch):
        monkeypatch.setattr("wireshark_mcp.installer._clients.sys.platform", "darwin")
        monkeypatch.setattr("wireshark_mcp.installer._clients.os.path.expanduser", lambda _: "/Users/tester")
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)

        configs = _get_client_configs()

        assert configs["Claude"] == (
            "/Users/tester/Library/Application Support/Claude",
            "claude_desktop_config.json",
        )
        assert configs["Zed"] == (
            "/Users/tester/.config/zed",
            "settings.json",
        )
        assert configs["VS Code"] == (
            "/Users/tester/Library/Application Support/Code/User",
            "settings.json",
        )

        monkeypatch.setenv("XDG_CONFIG_HOME", "/tmp/mac-xdg")
        assert _get_client_configs()["Zed"] == ("/tmp/mac-xdg/zed", "settings.json")

    def test_linux_client_configs_use_xdg(self, monkeypatch):
        monkeypatch.setattr("wireshark_mcp.installer._clients.sys.platform", "linux")
        monkeypatch.setattr("wireshark_mcp.installer._clients.os.path.expanduser", lambda _: "/home/tester")
        monkeypatch.setenv("XDG_CONFIG_HOME", "/tmp/xdg-config")

        configs = _get_client_configs()

        assert configs["VS Code"] == ("/tmp/xdg-config/Code/User", "settings.json")
        assert configs["Zed"] == ("/tmp/xdg-config/zed", "settings.json")

    def test_windows_client_configs_include_supported_paths(self, monkeypatch):
        monkeypatch.setattr("wireshark_mcp.installer._clients.sys.platform", "win32")
        monkeypatch.setenv("APPDATA", r"C:\Users\tester\AppData\Roaming")
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        monkeypatch.setattr("wireshark_mcp.installer._clients.os.path.expanduser", lambda _: r"C:\Users\tester")

        configs = _get_client_configs()

        assert configs["Claude"] == (
            r"C:\Users\tester\AppData\Roaming\Claude",
            "claude_desktop_config.json",
        )
        assert configs["Codex"] == (r"C:\Users\tester\.codex", "config.toml")
        assert configs["OpenCode"] == (r"C:\Users\tester\.config\opencode", "opencode.json")
        assert configs["VS Code"] == (
            r"C:\Users\tester\AppData\Roaming\Code\User",
            "settings.json",
        )

        monkeypatch.setenv("XDG_CONFIG_HOME", r"D:\xdg-config")
        assert _get_client_configs()["OpenCode"] == (r"D:\xdg-config\opencode", "opencode.json")

    def test_iter_wireshark_search_dirs_for_macos(self, monkeypatch):
        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.platform", "darwin")
        monkeypatch.setattr("wireshark_mcp.installer._detection.os.path.expanduser", lambda _: "/Users/tester")

        search_dirs = _iter_wireshark_search_dirs()

        assert "/Applications/Wireshark.app/Contents/MacOS" in search_dirs
        assert "/Applications/Wireshark.app/Contents/Helpers" in search_dirs
        assert "/Users/tester/Applications/Wireshark.app/Contents/MacOS" in search_dirs
        assert "/opt/homebrew/bin" in search_dirs

    def test_iter_wireshark_search_dirs_for_windows(self, monkeypatch):
        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.platform", "win32")
        monkeypatch.setattr("wireshark_mcp.installer._detection.os.path.expanduser", lambda _: r"C:\Users\tester")
        monkeypatch.setenv("LOCALAPPDATA", r"C:\Users\tester\AppData\Local")
        monkeypatch.setenv("PROGRAMFILES", r"C:\Program Files")
        monkeypatch.setenv("PROGRAMFILES(X86)", r"C:\Program Files (x86)")

        search_dirs = _iter_wireshark_search_dirs()

        assert r"C:\Program Files\Wireshark" in search_dirs
        assert r"C:\Program Files (x86)\Wireshark" in search_dirs
        assert r"C:\Users\tester\AppData\Local\Programs\Wireshark" in search_dirs

    def test_iter_wireshark_search_dirs_for_windows_without_programfiles_env(self, monkeypatch):
        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.platform", "win32")
        monkeypatch.setattr("wireshark_mcp.installer._detection.os.path.expanduser", lambda _: r"C:\Users\tester")
        monkeypatch.delenv("PROGRAMFILES", raising=False)
        monkeypatch.delenv("PROGRAMFILES(X86)", raising=False)
        monkeypatch.setenv("LOCALAPPDATA", r"C:\Users\tester\AppData\Local")

        search_dirs = _iter_wireshark_search_dirs()

        assert r"C:\Program Files\Wireshark" in search_dirs
        assert r"C:\Program Files (x86)\Wireshark" in search_dirs
        assert r"C:\Users\tester\AppData\Local\Programs\Wireshark" in search_dirs

    def test_iter_wireshark_search_dirs_for_linux(self, monkeypatch):
        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.platform", "linux")
        monkeypatch.setattr("wireshark_mcp.installer._detection.os.path.expanduser", lambda _: "/home/tester")

        search_dirs = _iter_wireshark_search_dirs()

        assert "/usr/bin" in search_dirs
        assert "/home/tester/.local/bin" in search_dirs
        assert "/home/tester/.linuxbrew/bin" in search_dirs
        assert "/opt/homebrew/bin" not in search_dirs
        assert all("flatpak" not in entry for entry in search_dirs)

    def test_find_wireshark_tool_path_skips_non_executable_files(self, tmp_path, monkeypatch):
        from wireshark_mcp.installer._detection import _find_wireshark_tool_path

        monkeypatch.setattr("wireshark_mcp.installer._detection.sys.platform", "linux")
        bad_tshark = tmp_path / "tshark"
        bad_tshark.write_text("#!/bin/sh\n", encoding="utf-8")
        if os.name == "nt":
            orig_access = os.access
            target = os.path.normcase(str(bad_tshark))
            monkeypatch.setattr(
                "wireshark_mcp.toolchain.os.access",
                lambda path, mode: (
                    False if os.path.normcase(str(path)) == target and bool(mode & os.X_OK) else orig_access(path, mode)
                ),
            )
        else:
            bad_tshark.chmod(0)

        monkeypatch.setenv("WIRESHARK_MCP_TSHARK_PATH", str(bad_tshark))
        monkeypatch.setenv("PATH", "")
        assert _find_wireshark_tool_path("tshark") != str(bad_tshark)

    def test_doctor_warns_on_non_executable_env_override_and_notes_extcap(self, tmp_path, monkeypatch, capsys):
        bad_dumpcap = tmp_path / "dumpcap"
        bad_dumpcap.write_text("#!/bin/sh\n", encoding="utf-8")
        if os.name == "nt":
            orig_access = os.access
            target = os.path.normcase(str(bad_dumpcap))
            monkeypatch.setattr(
                "wireshark_mcp.toolchain.os.access",
                lambda path, mode: (
                    False if os.path.normcase(str(path)) == target and bool(mode & os.X_OK) else orig_access(path, mode)
                ),
            )
        else:
            bad_dumpcap.chmod(0)
        monkeypatch.setattr("wireshark_mcp.toolchain.sys.platform", "linux")
        monkeypatch.setenv("WIRESHARK_MCP_DUMPCAP_PATH", str(bad_dumpcap))
        monkeypatch.delenv("WIRESHARK_MCP_CAPTURE_BACKEND", raising=False)

        fake_tools = {
            "WIRESHARK_MCP_TSHARK_PATH": "/opt/tools/tshark",
            "WIRESHARK_MCP_CAPINFOS_PATH": None,
            "WIRESHARK_MCP_MERGECAP_PATH": None,
            "WIRESHARK_MCP_EDITCAP_PATH": None,
            "WIRESHARK_MCP_DUMPCAP_PATH": "/opt/tools/dumpcap",
            "WIRESHARK_MCP_TEXT2PCAP_PATH": None,
        }
        with (
            patch("wireshark_mcp.installer._clients._get_client_configs", return_value={}),
            patch("wireshark_mcp.installer._doctor._detect_wireshark_tool_paths", return_value=fake_tools),
        ):
            print_install_doctor(output_format="text")

        output = capsys.readouterr().out
        assert "WIRESHARK_MCP_DUMPCAP_PATH" in output
        assert "Preferred capture backend : dumpcap" in output
        assert "WIRESHARK_MCP_CAPTURE_BACKEND=tshark" in output
