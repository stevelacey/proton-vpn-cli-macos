import contextlib
import os
import sys

import pytest

from proton.vpn.macos import cli, wireguard, privileged
from proton.vpn.macos import killswitch as cli_killswitch


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv(cli.LOCK_HELD, raising=False)
    (tmp_path / ".cache" / "Proton" / "VPN").mkdir(parents=True)
    return tmp_path


def test_runtime_dirs_are_under_the_home_directory(home, monkeypatch):
    import tempfile
    monkeypatch.setattr(tempfile, "gettempdir", lambda: "/tmp/x")
    assert cli._get_dir_paths(None) == (str(home / ".config"), str(home / ".cache"), "/tmp/x")


def test_create_registry_registers_the_macos_backend(monkeypatch):
    # The backend is only valid where wg-quick and the root helper are installed, unlike on CI.
    monkeypatch.setattr(wireguard.WgQuickWireguard, "validate", classmethod(lambda cls: True))
    registry = cli.create_registry()
    assert registry.get("wireguard").backend == "wgquick"
    assert registry.get("killswitch-pf") is cli_killswitch.PfKillSwitch


def test_install_plugs_in_the_macos_backends(monkeypatch):
    registered = {}
    monkeypatch.setattr(cli.Loader, "set_all", lambda kind, backends: registered.update({kind: backends}))
    monkeypatch.setattr(cli.ProtonVPNAPI, "create_registry", cli.ProtonVPNAPI.create_registry)
    from proton.vpn.cli.commands import server
    monkeypatch.setattr(server, "wait_for_current_tasks", server.wait_for_current_tasks)
    cli.install()
    assert "killswitch" not in registered
    assert registered["keyring"]["keychain"] is cli.KeychainKeyring
    assert registered["split_tunneling"] == {}
    assert cli.ProtonVPNAPI.create_registry() is not None


def test_wait_for_current_tasks_ignores_cancelled_tasks(monkeypatch, capsys):
    import asyncio
    from proton.vpn.cli.commands import server
    monkeypatch.setattr(server, "wait_for_current_tasks", server.wait_for_current_tasks)
    cli._wait_for_current_tasks_ignoring_cancelled()

    async def main():
        async def cancelled():
            raise asyncio.CancelledError

        async def slow():
            await asyncio.sleep(10)

        task = asyncio.ensure_future(cancelled())
        await asyncio.sleep(0)
        await server.wait_for_current_tasks()
        assert task.cancelled()
        slow_task = asyncio.ensure_future(slow())
        await server.wait_for_current_tasks(timeout=0.01)
        slow_task.cancel()

    asyncio.run(main())
    assert "Timed out after 0.01s" in capsys.readouterr().out


def test_locked_sets_and_clears_the_marker(home):
    with cli.locked():
        assert os.environ[cli.LOCK_HELD] == "1"
        assert (home / ".cache" / "Proton" / "VPN" / ".lock").exists()
    assert cli.LOCK_HELD not in os.environ


def test_locked_lets_children_through(home, monkeypatch):
    monkeypatch.setenv(cli.LOCK_HELD, "1")
    with cli.locked():
        pass
    assert os.environ[cli.LOCK_HELD] == "1"
    assert not (home / ".cache" / "Proton" / "VPN" / ".lock").exists()


@pytest.fixture
def proton_main(home, monkeypatch):
    import proton.vpn.cli
    calls = []
    monkeypatch.setattr(cli, "install", lambda: calls.append("install"))
    monkeypatch.setattr(proton.vpn.cli, "main", lambda **kw: calls.append(kw))
    monkeypatch.setattr(cli, "locked", lambda: contextlib.nullcontext(calls.append("locked")))
    monkeypatch.setattr(privileged, "is_set_up", lambda: True)
    return calls


def test_main_locks_commands_that_change_things(proton_main, monkeypatch):
    from proton.vpn.macos import vpn
    monkeypatch.setattr(vpn, "keep_watching", lambda: proton_main.append("watch"))
    monkeypatch.setattr(vpn, "drop_dead_tunnel", lambda: proton_main.append("drop"))
    monkeypatch.setattr(sys, "argv", ["protonvpn", "connect", "--p2p"])
    cli.main()
    assert proton_main == ["install", "locked", "drop", {"allow_concurrency": True}, "watch"]


def test_main_does_not_lock_read_only_commands(proton_main, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["protonvpn", "--json", "status"])
    cli.main()
    assert proton_main == ["install", {"allow_concurrency": True}]


def test_main_refuses_to_connect_before_setup(proton_main, monkeypatch):
    monkeypatch.setattr(privileged, "is_set_up", lambda: False)
    monkeypatch.setattr(sys, "argv", ["protonvpn", "connect"])
    with pytest.raises(SystemExit, match="run `protonvpn setup`"):
        cli.main()


def test_main_shows_connects_help_before_setup(proton_main, monkeypatch):
    monkeypatch.setattr(privileged, "is_set_up", lambda: False)
    monkeypatch.setattr(sys, "argv", ["protonvpn", "connect", "--help"])
    cli.main()
    assert proton_main[-1] == {"allow_concurrency": True}


@pytest.mark.parametrize("port_forwarding, features, expected", [
    (True, ["P2P"], "Port forwarding is active on this server: run 'protonvpn status' for the port.\n"),
    (True, [], "Proton's note\n"),
    (False, ["P2P"], "Proton's note\n"),
])
def test_connect_points_to_status_for_the_forwarded_port(monkeypatch, capsys, port_forwarding, features, expected):
    import asyncio
    import types
    from proton.vpn.cli.commands import server
    from proton.vpn.session.servers.types import ServerFeatureEnum

    async def protons(controller, logical):
        print("Proton's note")

    monkeypatch.setattr(server, "_display_relevant_server_capabilities", protons)
    cli._explain_port_forwarding()

    async def get_settings():
        return types.SimpleNamespace(features=types.SimpleNamespace(port_forwarding=port_forwarding))

    controller = types.SimpleNamespace(get_settings=get_settings)
    logical = types.SimpleNamespace(features=[getattr(ServerFeatureEnum, f) for f in features])
    asyncio.run(server._display_relevant_server_capabilities(controller, logical))
    assert capsys.readouterr().out.strip() == expected.strip()


def test_port_forwarding_messages_point_to_status_not_protons_linux_guide(monkeypatch):
    from proton.vpn.cli.commands import feature_setting_definitions as definitions, settings
    feature = definitions.PORT_FORWARDING_FEATURE
    monkeypatch.setattr(feature, "help_epilog", feature.help_epilog)
    monkeypatch.setattr(settings, "_feature_specific_success_postfix", settings._feature_specific_success_postfix)
    command = settings.set_group.commands[feature.command]
    monkeypatch.setattr(command, "epilog", command.epilog)
    cli._explain_port_forwarding()
    assert settings._feature_specific_success_postfix(feature, "enabled") == ""
    assert "natpmpc" not in command.epilog and "#linux" not in command.epilog
    assert "'protonvpn status' shows it" in command.epilog
    assert "Examples:" in command.epilog
    # Once is enough.
    cli._explain_port_forwarding()
    assert command.epilog.count("How It Works") == 1


def test_unexpected_errors_point_to_the_forks_issues(monkeypatch, capsys):
    import proton.vpn.cli as proton_cli
    monkeypatch.setattr(proton_cli, "click", proton_cli.click)
    cli._report_errors_here()
    proton_cli.click.echo(
        "An unexpected error occurred. Please try again.\n"
        "If the error persists please contact customer support: "
        "https://protonvpn.com/support/contact?subject=%5BCLI%5D&os=Linux&platform=VPN%20for%20Linux"
    )
    proton_cli.click.echo("Connected.")
    assert capsys.readouterr().out == (
        "An unexpected error occurred. Please try again.\n"
        f"If it persists, please open an issue: {cli.ISSUES}\n"
        "Connected.\n"
    )
    # The rest of click is still click.
    assert proton_cli.click.Abort is __import__("click").Abort


def test_main_explains_a_locked_keychain(proton_main, monkeypatch, capsys):
    import proton.vpn.cli
    from proton.vpn.macos.keychain import KeychainLocked

    def fail(**kwargs):
        try:
            raise KeychainLocked()
        except KeychainLocked:
            cli._report_errors_here()
            proton.vpn.cli.click.echo("An unexpected error occurred.\nIf the error persists ... os=Linux")
            raise

    monkeypatch.setattr(proton.vpn.cli, "main", fail)
    monkeypatch.setattr(sys, "argv", ["protonvpn", "signin", "someone"])
    with pytest.raises(SystemExit, match="Error: Your login keychain is locked"):
        cli.main()
    assert "unexpected" not in capsys.readouterr().out


def test_main_passes_other_errors_on(proton_main, monkeypatch):
    import proton.vpn.cli
    monkeypatch.setattr(proton.vpn.cli, "main", lambda **kw: (_ for _ in ()).throw(RuntimeError("boom")))
    monkeypatch.setattr(sys, "argv", ["protonvpn", "status"])
    with pytest.raises(RuntimeError, match="boom"):
        cli.main()


def test_sentry_3_gets_configure_scope_back(monkeypatch):
    import sentry_sdk
    monkeypatch.delattr(sentry_sdk, "configure_scope")
    cli._support_sentry_3()
    with sentry_sdk.configure_scope() as scope:
        assert scope is sentry_sdk.get_current_scope()


def test_older_sentry_keeps_its_configure_scope():
    import sentry_sdk
    original = sentry_sdk.configure_scope
    cli._support_sentry_3()
    assert sentry_sdk.configure_scope is original


def test_crash_reports_go_to_our_sentry(monkeypatch):
    from proton.vpn.core import usage
    monkeypatch.setattr(usage, "DSN", "https://proton")
    monkeypatch.setattr(usage, "PRIVACY_REPLACEMENTS", list(usage.PRIVACY_REPLACEMENTS))
    monkeypatch.setattr(usage.UsageReporting, "_sanitize_event", usage.UsageReporting._sanitize_event)
    cli._report_crashes_here()
    cli._report_crashes_here()  # install() can run more than once
    assert usage.DSN == cli.SENTRY_DSN
    event = usage.UsageReporting._sanitize_event({"message": "/Users/someone/x"}, None, user_name="someone")
    assert event["release"].startswith("proton-vpn-cli-macos@")
    assert event["message"] == "/Users/<HIDDEN>/x"
    assert len(usage.PRIVACY_REPLACEMENTS) == 4


def test_dropped_crash_reports_stay_dropped(monkeypatch):
    from proton.vpn.core import usage
    monkeypatch.setattr(usage.UsageReporting, "_sanitize_event", staticmethod(lambda event, hint, **kw: None))
    cli._report_crashes_here()
    assert usage.UsageReporting._sanitize_event({}, None) is None
