"""Helpers the steps and hooks share: execute a command (protonvpn, nmcli...), read the test accounts and the VPN
connections. The commands run on machine: the machine the plugin leased for the scenario (environment.py sets it),
None: this machine."""

import os
import shlex
import subprocess
from dataclasses import dataclass

# The CLI names its NetworkManager connections "ProtonVPN <server>", e.g. "ProtonVPN SE#10".
VPN_CONNECTION_PREFIX = "ProtonVPN"
TIMEOUT = 60
# What getpass prints on stderr when stdin is not a terminal.
GETPASS_PROMPT = "Warning: Password input may be echoed.\nPassword: \n"

machine = None  # the scenario's leased machine (its run), set by environment.py


def execute_command_with_args(command: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    """Execute `<command> <args>`, return its exit code, stdout and stderr.

    In a session of its own, without a terminal: a prompt reads an empty stdin and fails instead of waiting for the
    terminal behave runs in.
    """
    if machine:
        return machine.run(shlex.join([command, *args]), timeout=TIMEOUT)
    return subprocess.run([command, *args], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          start_new_session=True, timeout=TIMEOUT, check=False)


def execute_protonvpn_with_args(args: list[str]) -> subprocess.CompletedProcess[str]:
    """Execute `protonvpn <args>`, return its exit code, stdout and stderr."""
    return execute_command_with_args("protonvpn", args)


def execute_protonvpn_with_args_and_password(args: list[str], password: str) -> subprocess.CompletedProcess[str]:
    """Execute `protonvpn <args>` with password on its stdin, return its exit code, stdout and stderr.

    Without a terminal, getpass reads the password from stdin and prompts on stderr: that prompt is dropped, so stderr
    holds only the CLI's output. Python's GetPassWarning is off too.
    """
    command = ["env", "PYTHONWARNINGS=ignore::getpass.GetPassWarning", "protonvpn", *args]
    if machine:
        result = machine.run(shlex.join(command), stdin=password, timeout=TIMEOUT)
    else:
        result = subprocess.run(command, input=password, capture_output=True, text=True, start_new_session=True,
                                timeout=TIMEOUT, check=False)
    result.stderr = result.stderr.removeprefix(GETPASS_PROMPT)
    return result


@dataclass(frozen=True)
class TestAccount:
    user: str
    username: str
    password: str


def get_test_account(user: str) -> TestAccount | None:
    """Return the test account of user (free_user, plus_user...) from <USER>_USERNAME and <USER>_PASSWORD
    (FREE_USER_USERNAME...), None if either is not set."""
    username = os.getenv(f"{user.upper()}_USERNAME")
    password = os.getenv(f"{user.upper()}_PASSWORD")
    if not username or not password:
        return None
    return TestAccount(user, username, password)


def get_vpn_connections() -> list[str]:
    """Return the names of the active Proton VPN connections in NetworkManager."""
    result = execute_command_with_args("nmcli", ["-t", "-f", "NAME", "connection", "show", "--active"])
    assert result.returncode == 0, f"nmcli exit code {result.returncode}: {result.stderr}"
    names = result.stdout.splitlines()
    return [name for name in names if name.startswith(VPN_CONNECTION_PREFIX)]


def vpn_connection_is_active() -> bool:
    return bool(get_vpn_connections())

