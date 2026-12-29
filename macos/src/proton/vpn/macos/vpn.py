"""Proton VPN on macOS: Proton's CLI, plus short commands and the Mac setup.

  protonvpn setup              one-time setup: lets connecting run without your password, and signs you in
  protonvpn                    the current connection (--json)
  protonvpn <country>          the fastest server in a country, e.g. protonvpn swiss, protonvpn ch
  protonvpn <server>           a specific server, e.g. protonvpn CH#10
  protonvpn fastest            the fastest server anywhere
  protonvpn random [country]   a random server, anywhere or in a country
  protonvpn sc [country]       through Secure Core; also p2p and tor, e.g. protonvpn p2p nl
  protonvpn city [mode] <city> the fastest server in a city, e.g. protonvpn city new york
  protonvpn off                disconnect
  protonvpn servers [modes] <country>  a country's servers by city, least loaded first (--json)
  protonvpn list [query]       matching countries (--json)
  protonvpn dns <choice>       proton, cloudflare, google, opendns or quad9
  protonvpn settings           NetShield, kill switch and port forwarding (--json)
  protonvpn set <setting> <value>  change a setting, e.g. protonvpn set netshield malware-only
  protonvpn account            the signed-in account and plan (--json)
  protonvpn signin <username>  sign in; protonvpn signout signs out
  protonvpn ip                 the IP address sites see, while connected
  protonvpn port               the forwarded port, while port forwarding's on
  protonvpn watch              reconnect when the connection dies and keep the forwarded port alive
                               (started for you, in the background)

Proton's own commands work too: connect, disconnect, status, servers, countries, cities, config,
signin, signout and info (protonvpn <command> --help). Status and the country list are read from
Proton's caches, so they're instant and work offline.
"""
import importlib.util
import json
import os
import re
import sys
import time
import unicodedata
from pathlib import Path

from proton.vpn.macos.tunnel import tunnel_device

# This command, for launchd to run it in the background; Proton's CLI renames it in sys.argv.
COMMAND = os.path.abspath(sys.argv[0])

CACHE = Path.home() / ".cache" / "Proton" / "VPN"
SERVER_LIST = CACHE / "serverlist.json"
CONNECTION = CACHE / "connection" / "connection_persistence.json"
EXIT_IP = CACHE / "connection" / "exit_ip"
WG_CONFIG = CACHE / "connection" / "proton.conf"
# Proton's server at the far end of the tunnel, which answers NAT-PMP and DNS.
TUNNEL_GATEWAY = "10.2.0.1"

# DNS choices besides Proton's own.
DNS_PROVIDERS = {
    "cloudflare": ["1.1.1.1", "1.0.0.1"],
    "google": ["8.8.8.8", "8.8.4.4"],
    "opendns": ["208.67.222.222", "208.67.220.220"],
    "quad9": ["9.9.9.9", "149.112.112.112"],
}
SETTINGS = Path.home() / ".config" / "Proton" / "VPN" / "settings.json"

ALIASES = {
    "AE": ["uae", "emirates", "dubai"],
    "BA": ["bosnia"],
    "CH": ["swiss", "schweiz", "suisse"],
    "CN": ["china"],
    "CZ": ["czech", "czech republic"],
    "DE": ["german", "deutschland"],
    "ES": ["spanish", "espana"],
    "FR": ["french"],
    "UK": ["gb", "britain", "great britain", "england", "british"],
    "HK": ["hongkong"],
    "IT": ["italian"],
    "JP": ["japanese"],
    "KR": ["korea"],
    "MM": ["burma"],
    "NL": ["holland", "dutch"],
    "PS": ["palestine"],
    "TR": ["turkey"],
    "US": ["usa", "america", "states"],
    "CI": ["ivory coast"],
    "CD": ["congo", "drc"],
}

# Server feature bits, as in api-core's ServerFeatureEnum.
SECURE_CORE_FEATURE, TOR_FEATURE, P2P_FEATURE, STREAMING_FEATURE = 1, 2, 4, 8

SERVER_NAME = re.compile(r"^[A-Za-z]{2}(-[A-Za-z]{2})?#\d+(-TOR)?$", re.IGNORECASE)
SECURE_CORE = re.compile(r"^[A-Z]{2}-[A-Z]{2}#")

# Leading words that pick which servers to connect to, as Proton CLI options.
MODES = {
    "random": "--random",
    "securecore": "--securecore",
    "sc": "--securecore",
    "p2p": "--p2p",
    "tor": "--tor",
}


def _country_codes():
    """Proton's country names, loaded by path to skip importing the rest of api-core."""
    import proton.vpn  # pylint: disable=import-outside-toplevel
    for path in proton.vpn.__path__:
        file = Path(path, "session", "servers", "country_codes.py")
        if file.exists():
            spec = importlib.util.spec_from_file_location("country_codes", file)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise RuntimeError("Proton's country_codes module is missing")


def country_name(code):
    return _country_codes().get_country_name_by_code(code) or code


def fold(s):
    return "".join(c for c in unicodedata.normalize("NFKD", s.lower()) if not unicodedata.combining(c))


def logicals():
    try:
        return json.loads(SERVER_LIST.read_text())["LogicalServers"]
    except (OSError, ValueError, KeyError):
        return []


def max_tier():
    """The highest server tier the account can use: 0 on Proton Free, 2 on paid plans."""
    try:
        return json.loads(SERVER_LIST.read_text()).get("MaxTier", 2)
    except (OSError, ValueError):
        return 2


def countries():
    """Countries with regular servers on the account's plan, and what any of their servers support."""
    found = {}
    tier = max_tier()
    for logical in logicals():
        if logical.get("Tier", 0) > tier:
            continue
        features = logical.get("Features", 0)
        country = found.setdefault(logical["ExitCountry"], {"servers": 0, "features": set(), "combos": set()})
        if features & SECURE_CORE_FEATURE:
            country["features"].add("securecore")
            continue
        # Which features servers have together, so filtering by several finds a server with them all.
        country["combos"].add(tuple(name for flag, name in (
            (P2P_FEATURE, "p2p"), (STREAMING_FEATURE, "streaming"), (TOR_FEATURE, "tor")) if features & flag))
        if features & TOR_FEATURE:
            country["features"].add("tor")
            continue
        country["servers"] += 1
        if features & P2P_FEATURE:
            country["features"].add("p2p")
        if features & STREAMING_FEATURE:
            country["features"].add("streaming")
        if logical.get("HostCountry"):
            # Smart routing: the server is hosted in another country.
            country["features"].add("smartrouting")

    names = _country_codes()
    return [
        {
            "code": code,
            "name": names.get_country_name_by_code(code) or code,
            "servers": country["servers"],
            "aliases": ALIASES.get(code, []),
            "features": sorted(country["features"]),
            "combos": sorted(list(combo) for combo in country["combos"]),
        }
        for code, country in found.items()
        if country["servers"]
    ]


def servers(code, modes=()):
    """A country's online servers for some modes (sc, p2p, tor), by city, least loaded first."""
    modes = {"sc" if m == "securecore" else m for m in ([modes] if isinstance(modes, str) else modes)}
    tier = max_tier()
    cities = {}
    for logical in logicals():
        features = logical.get("Features", 0)
        if logical["ExitCountry"] != code or logical.get("Status") != 1 or logical.get("Tier", 0) > tier:
            continue
        if bool(features & SECURE_CORE_FEATURE) != ("sc" in modes):
            continue
        if bool(features & TOR_FEATURE) != ("tor" in modes):
            continue
        if "p2p" in modes and not features & P2P_FEATURE:
            continue
        cities.setdefault(logical.get("City") or "", []).append({
            "name": logical["Name"],
            "load": logical.get("Load", 0),
            "entry": logical.get("EntryCountry"),
            "features": [name for flag, name in ((P2P_FEATURE, "p2p"), (STREAMING_FEATURE, "streaming"),
                                                 (TOR_FEATURE, "tor")) if features & flag],
        })
    return [
        {"city": city, "servers": sorted(found, key=lambda s: (s["load"], s["name"]))}
        for city, found in sorted(cities.items())
    ]


def match(query, items):
    """Rank countries for a query: code, name, then alias and word prefixes, then substrings."""
    q = fold(query.strip())
    if not q:
        return sorted(items, key=lambda c: c["name"])

    ranked = []
    for c in items:
        name = fold(c["name"])
        aliases = c["aliases"]
        words = name.replace("-", " ").replace("&", " ").split()
        if q == c["code"].lower() or q == name or q in aliases:
            score = 0
        elif name.startswith(q) or any(a.startswith(q) for a in aliases):
            score = 1
        elif any(w.startswith(q) for w in words):
            score = 2
        elif q in name:
            score = 3
        else:
            continue
        ranked.append((score, c["name"], c))
    return [c for _, _, c in sorted(ranked, key=lambda r: (r[0], r[1]))]


def locate(result):
    """Adds the server's country, city and load, from the server list."""
    for logical in logicals():
        if logical.get("Name") == result["server"]:
            result["code"] = logical["ExitCountry"]
            result["country"] = country_name(logical["ExitCountry"])
            result["city"] = logical.get("City")
            if "Load" in logical:
                result["load"] = logical["Load"]
            result["p2p"] = bool(logical.get("Features", 0) & P2P_FEATURE)
            break
    return result


def status():
    """The current connection, from the files Proton's CLI and wg-quick leave behind."""
    try:
        persisted = json.loads(CONNECTION.read_text())
        server = persisted["server"]
    except (OSError, ValueError, KeyError):
        persisted, server = {}, None

    # The backend writes the tunnel's config before Proton confirms the connection
    # and saves it, so a recent config for another connection means one is starting.
    try:
        header = WG_CONFIG.read_text().splitlines()[:2]
        connecting = (
            header[0].removeprefix("# Connection ") != persisted.get("connection_id")
            and time.time() - WG_CONFIG.stat().st_mtime < 60
        )
    except (OSError, IndexError):
        connecting = False
    if connecting:
        return locate({"state": "Connecting", "server": header[1].removeprefix("# Server ")})

    if not server:
        return {"state": "Disconnected"}

    device = tunnel_device()
    result = {
        "state": "Connected" if device else "Dropped",
        "server": server.get("server_name"),
        "entry_ip": server.get("server_ip"),
    }
    if device:
        # For live speeds, from the interface's byte counters.
        result["interface"] = device
    locate(result)
    try:
        result["ip"] = EXIT_IP.read_text().strip()
    except OSError:
        pass
    try:
        if result["state"] == "Connected" and settings()["port_forwarding"]:
            result["port"] = int(forwarded_port_path().read_text().strip())
    except (OSError, ValueError):
        pass
    return result


def settings():
    """Proton's settings that apps toggle, from its settings file."""
    try:
        data = json.loads(SETTINGS.read_text())
    except (OSError, ValueError):
        data = {}
    features = data.get("features", {})
    return {
        "netshield": features.get("netshield", 1),
        "kill_switch": data.get("killswitch", 0),
        "port_forwarding": features.get("port_forwarding", False),
        "dns": dns_choice(data.get("custom_dns", {})),
    }


def dns_choice(custom_dns):
    """Which DNS is in use: proton, one of DNS_PROVIDERS, or custom."""
    if not custom_dns.get("enabled"):
        return "proton"
    ips = [entry.get("ip") if isinstance(entry, dict) else entry for entry in custom_dns.get("ip_list", [])]
    return next((name for name, servers in DNS_PROVIDERS.items() if ips == servers), "custom")


def set_dns(choice):
    """Switches DNS, reconnecting to the same server, since DNS is part of the tunnel's config."""
    from proton.vpn.macos.cli import locked  # pylint: disable=import-outside-toplevel
    if choice not in ("proton", *DNS_PROVIDERS):
        sys.exit(f"protonvpn: unknown DNS '{choice}' (proton, {', '.join(DNS_PROVIDERS)})")

    with locked():
        current = status()
        if current["state"] == "Connected":
            run_protonvpn("disconnect")
        if choice in DNS_PROVIDERS:
            run_protonvpn("config", "set", "custom-dns", "on", "--dns", ",".join(DNS_PROVIDERS[choice]))
        else:
            run_protonvpn("config", "set", "custom-dns", "off")
        if current["state"] == "Connected":
            protonvpn("connect", current["server"])


def set_setting(name, value):
    """
    Changes a setting through Proton's CLI, which refuses to change the kill switch
    while connected; for that, this disconnects, changes it and reconnects.
    """
    from proton.vpn.macos.cli import locked  # pylint: disable=import-outside-toplevel
    with locked():
        current = status()
        if name != "kill-switch" or current["state"] != "Connected":
            protonvpn("config", "set", name, value)
            if name == "port-forwarding" and value == "on":
                report_forwarded_port()
            return

        run_protonvpn("disconnect")
        run_protonvpn("config", "set", name, value)
        protonvpn("connect", current["server"])


def run_protonvpn(*args):
    """Runs Proton's CLI in a separate process, for when one command isn't the last."""
    import subprocess  # pylint: disable=import-outside-toplevel
    result = subprocess.run([sys.executable, "-m", "proton.vpn.macos.cli", *args], check=False)
    if result.returncode:
        sys.exit(result.returncode)


def account():
    """The signed-in account's name and plan, or None when signed out."""
    from proton.vpn.macos import cli  # pylint: disable=import-outside-toplevel
    cli.install()
    # pylint: disable=import-outside-toplevel
    from proton.vpn.core.api import ProtonVPNAPI, ClientTypeMetadata
    api = ProtonVPNAPI(ClientTypeMetadata(type="cli"))
    if not api.is_user_logged_in():
        return None
    # Tier 0 is Proton Free, which can only connect to the fastest free server.
    return {"username": api.account_name, "plan": api.account_data.plan_title or "Free", "tier": api.account_data.max_tier}


def signin_from_stdin():
    """
    Signs in with Proton's own signin command, answering its prompts from lines on stdin,
    for apps without a terminal: the username, then the password, then 2FA codes when asked for.

    Proton's CLI reads the password from the terminal, so it runs in a pseudo-terminal.
    Prints "2fa" when a code is needed, "2fa invalid" when one was wrong, then "ok <account>"
    or "error <message>".
    """
    import pty  # pylint: disable=import-outside-toplevel
    import select  # pylint: disable=import-outside-toplevel

    def reply(line):
        print(line, flush=True)

    username = sys.stdin.readline().strip()
    password = sys.stdin.readline().rstrip("\n")
    verification = False
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(sys.executable, [sys.executable, "-m", "proton.vpn.macos.cli", "signin", username, "--totp"])

    output = ""
    while True:
        try:
            ready, _, _ = select.select([fd], [], [], 120)
            chunk = os.read(fd, 4096).decode(errors="replace") if ready else ""
        except OSError:
            chunk = ""
        if not chunk:
            break
        output += chunk
        if output.rstrip().endswith("Password:"):
            os.write(fd, (password + "\n").encode())
            output = ""
        elif output.rstrip().endswith("2FA Token:"):
            reply("2fa invalid" if "Invalid two-factor" in output else "2fa")
            os.write(fd, (sys.stdin.readline().strip() + "\n").encode())
            output = ""
        elif output.rstrip().endswith("Press Enter once you've completed it"):
            # A human verification is completed in a browser and then confirmed at a terminal. Ctrl+C
            # ends the command, which signs out the session Proton's API is holding.
            os.write(fd, b"\x03")
            verification = True
            output = ""
    _, status = os.waitpid(pid, 0)
    if verification:
        reply(f"error Proton asks for a human verification. Sign in with 'protonvpn signin {username}' in a terminal.")
        return
    found = re.search(r"Successfully signed in as '(.+)'", output)
    if status == 0 and found:
        reply(f"ok {found.group(1)}")
    else:
        errors = [line.removeprefix("Error: ") for line in output.splitlines() if line.startswith("Error")]
        reply("error " + (errors[-1] if errors else output.strip().splitlines()[-1] if output.strip() else "Sign in failed"))


def forwarded_port_path():
    import tempfile  # pylint: disable=import-outside-toplevel
    return Path(tempfile.gettempdir(), "Proton", "VPN", "forwarded_port")


def nat_pmp_map(protocol, lifetime=60):
    """Asks Proton's server for a port mapping over NAT-PMP, returning the external port."""
    import socket  # pylint: disable=import-outside-toplevel
    import struct  # pylint: disable=import-outside-toplevel
    opcode = {"udp": 1, "tcp": 2}[protocol]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        # Version 0, opcode, reserved, internal port 0 (Proton maps it 1:1), suggested port 0, lifetime.
        sock.sendto(struct.pack("!BBHHHI", 0, opcode, 0, 0, 0, lifetime), (TUNNEL_GATEWAY, 5351))
        data, _ = sock.recvfrom(16)
    _, _, result, _, _, external, _ = struct.unpack("!BBHIHHI", data)
    if result:
        raise OSError(f"NAT-PMP error {result}")
    return external


def forwarding(current):
    """Whether a connection should have a forwarded port: port forwarding's on, and it's a P2P server."""
    return current["state"] == "Connected" and current.get("p2p", True) and settings()["port_forwarding"]


def watched_path():
    import tempfile  # pylint: disable=import-outside-toplevel
    return Path(tempfile.gettempdir(), "Proton", "VPN", "watching")


def similar_server(dead):
    """
    The least busy server like one that's gone down: in the same country, with the same Secure Core,
    Tor and P2P, on the same plan or a lower one, preferring its city. A Secure Core server also keeps
    its entry country, which people pick for where it is.
    """
    found = next((logical for logical in logicals() if logical.get("Name") == dead), None)
    if not found:
        return None
    modes = SECURE_CORE_FEATURE | TOR_FEATURE | P2P_FEATURE
    candidates = [
        logical for logical in logicals()
        if logical.get("Name") != dead and logical.get("Status", 1)
        and logical.get("ExitCountry") == found.get("ExitCountry")
        and logical.get("Features", 0) & modes == found.get("Features", 0) & modes
        and logical.get("Tier", 0) <= found.get("Tier", 0)
        and (not found.get("Features", 0) & SECURE_CORE_FEATURE
             or logical.get("EntryCountry") == found.get("EntryCountry"))
    ]
    candidates.sort(key=lambda logical: (logical.get("City") != found.get("City"), logical.get("Score", 0)))
    return candidates[0]["Name"] if candidates else None


def network_up():
    """Whether the Mac has a network to reconnect over: a default route, which the tunnel doesn't replace."""
    import subprocess  # pylint: disable=import-outside-toplevel
    return subprocess.run(["/sbin/route", "-n", "get", "default"], capture_output=True, check=False).returncode == 0


def reconnect(current):
    """Connects to another server like the one whose tunnel has died, which is usually down."""
    from proton.vpn.macos.cli import locked  # pylint: disable=import-outside-toplevel
    with locked():
        # Something else may have connected or disconnected while this waited its turn.
        latest = status()
        if latest["state"] not in ("Connected", "Dropped") or latest.get("server") != current["server"] \
                or tunnel_alive():
            return
        server = similar_server(current["server"])
        if not server and SECURE_CORE.search(current["server"] or ""):
            # Connecting by country would drop Secure Core, or its entry country, without saying so.
            print(f"The connection to {current['server']} stopped working and no other Secure Core server on "
                  "its route is up; trying again shortly, or connect to another one yourself", flush=True)
            return
        print(f"The connection to {current['server']} stopped working; connecting to "
              f"{server or current.get('country') or 'the fastest server'}", flush=True)
        if server:
            run_protonvpn("connect", server)
        else:
            run_protonvpn("connect", *(["--country", current["code"]] if current.get("code") else []))


def forward_port():
    """Renews the forwarded port, returning how long to wait before renewing it again."""
    path = forwarded_port_path()
    try:
        port = nat_pmp_map("udp")
        nat_pmp_map("tcp")
    except OSError as exc:
        # Tries again soon, e.g. just after port forwarding's turned on, before the server hands out ports.
        print(f"protonvpn: couldn't renew the forwarded port: {exc}", file=sys.stderr, flush=True)
        return 2
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists() or path.read_text().strip() != str(port):
        # Replaced rather than rewritten, which tells anything watching its folder.
        new = path.with_name(path.name + ".new")
        new.write_text(str(port))
        new.replace(path)
        print(f"Forwarded port {port}", flush=True)
    else:
        os.utime(path)
    # Well inside the minute the server hands it out for.
    return 45


def watch():
    """
    Looks after the connection in the background, which Proton's apps do while they're open and
    its CLI can't: reconnects when the tunnel stops carrying traffic, say when its server goes down,
    and keeps the forwarded port alive, since Proton's server only hands it out for 60 seconds at a
    time. keep_watching has launchd run this; it stops when disconnected.
    """
    heartbeat = watched_path()
    heartbeat.parent.mkdir(parents=True, exist_ok=True)
    failures, renew_at = 0, 0.0
    while (current := status())["state"] in ("Connected", "Dropped"):
        # Shows it's running, for status to restart it when it isn't.
        heartbeat.touch()
        failures = 0 if current["state"] == "Connected" and tunnel_alive() else failures + 1
        if failures >= 3 and network_up():
            reconnect(current)
            failures, renew_at = 0, 0.0
            continue
        if forwarding(current):
            if time.time() >= renew_at:
                renew_at = time.time() + forward_port()
        else:
            forwarded_port_path().unlink(missing_ok=True)
            renew_at = 0.0
        time.sleep(5)
    forwarded_port_path().unlink(missing_ok=True)
    heartbeat.unlink(missing_ok=True)


WATCHER = "com.steve.protonvpn.watch"


def keep_watching():
    """
    Has launchd run `protonvpn watch` in the background while connected, from a LaunchAgent
    added the first time it's needed. It stops by itself when disconnected.
    """
    if status()["state"] != "Connected":
        return
    import plistlib  # pylint: disable=import-outside-toplevel
    import subprocess  # pylint: disable=import-outside-toplevel
    agent = Path.home() / "Library" / "LaunchAgents" / f"{WATCHER}.plist"
    domain = f"gui/{os.getuid()}"
    try:
        program = plistlib.loads(agent.read_bytes())["ProgramArguments"][0]
    except (OSError, ValueError, KeyError, IndexError):
        program = None
    if not program or not os.path.exists(program):
        command = [COMMAND] if os.path.basename(COMMAND) == "protonvpn" \
            else [sys.executable, "-m", "proton.vpn.macos.vpn"]
        subprocess.run(["/bin/launchctl", "bootout", f"{domain}/{WATCHER}"], capture_output=True, check=False)
        agent.parent.mkdir(parents=True, exist_ok=True)
        agent.write_bytes(plistlib.dumps({"Label": WATCHER, "ProgramArguments": [*command, "watch"]}))
    # Loading it again, or starting it while it runs, does nothing.
    subprocess.run(["/bin/launchctl", "bootstrap", domain, str(agent)], capture_output=True, check=False)
    subprocess.run(["/bin/launchctl", "kickstart", f"{domain}/{WATCHER}"], capture_output=True, check=False)


def report_forwarded_port(timeout=30):
    """Waits for the forwarded port, which takes a few seconds, and says what it is."""
    if not forwarding(status()):
        return
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            print(f"Forwarded port {int(forwarded_port_path().read_text())}")
            return
        except (OSError, ValueError):
            time.sleep(0.5)
    print("protonvpn: no forwarded port yet; protonvpn status shows it when there is one")


def renew_stalled_watching(current):
    """Restarts watching when it's stopped checking in, say after a crash."""
    try:
        stalled = time.time() - watched_path().stat().st_mtime > 60
    except OSError:
        stalled = True
    if stalled and current["state"] == "Connected":
        keep_watching()


def tunnel_alive(attempts=2):
    """Whether traffic gets through the tunnel: Proton's DNS server at its far end answers."""
    import socket  # pylint: disable=import-outside-toplevel
    import struct  # pylint: disable=import-outside-toplevel
    # A query for proton.me's address.
    query = struct.pack("!HHHHHH", 0x5052, 0x0100, 1, 0, 0, 0) + b"\x06proton\x02me\x00" + struct.pack("!HH", 1, 1)
    for _ in range(attempts):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            try:
                sock.sendto(query, (TUNNEL_GATEWAY, 53))
                sock.recvfrom(512)
                return True
            except OSError:
                pass
    return False


def drop_dead_tunnel():
    """
    Disconnects a connection that's stopped carrying traffic, say when its server goes down,
    before connecting again: Proton's CLI updates the server list first, which over a dead
    tunnel waits out its timeouts.
    """
    if status()["state"] == "Connected" and not tunnel_alive():
        run_protonvpn("disconnect")


def describe(s):
    if s["state"] == "Disconnected":
        return "Disconnected"
    if s["state"] == "Connecting":
        return f"Connecting to {s['server']}…"
    place = ", ".join(filter(None, [s.get("city"), s.get("country")]))
    text = f"{s['state']} to {s['server']}" if s["state"] == "Connected" else f"Dropped connection to {s['server']}"
    if place:
        text += f" ({place})"
    if s.get("ip") and s["state"] == "Connected":
        text += f", IP {s['ip']}"
    if s.get("port"):
        text += f", port {s['port']}"
    return text


def protonvpn(*args):
    """Runs Proton's CLI in this process."""
    from proton.vpn.macos import cli  # pylint: disable=import-outside-toplevel
    from proton.vpn.macos import privileged  # pylint: disable=import-outside-toplevel
    if args and args[0] == "connect":
        privileged.ensure_set_up()
    sys.argv[0] = "protonvpn"
    cli.install()
    from proton.vpn.cli import main as cli_main  # pylint: disable=import-outside-toplevel
    with cli.locked():
        if args and args[0] == "connect":
            drop_dead_tunnel()
        with cli.explain_keychain_locked():
            cli_main(allow_concurrency=True, cli_args=list(args))
    if args and args[0] in ("connect", "config"):
        keep_watching()


def connect(args):
    """Connects to the fastest server in a country, or a specific server, with any modes in front."""
    args = " ".join(args).split()  # Words in one argument or several, e.g. "sc ch"
    options = []
    while args and args[0] in MODES:
        options.append(MODES[args.pop(0)])
    query = " ".join(args)

    if not query or fold(query) in ("fastest", "any"):
        protonvpn("connect", *options)
        return

    if SERVER_NAME.match(query):
        protonvpn("connect", query.upper(), *options)
        return

    found = match(query, countries())
    if not found:
        if not SERVER_LIST.exists():
            # No cached server list yet, so let Proton's CLI work out the country.
            protonvpn("connect", "--country", query, *options)
            return
        sys.exit(f"protonvpn: no country matches '{query}' (try: protonvpn list)")

    current = status()
    if not options and current["state"] == "Connected" and current.get("code") == found[0]["code"] \
            and not SECURE_CORE.search(current["server"] or ""):
        print(f"Already connected to {current['server']} ({current['country']})")
        return
    protonvpn("connect", "--country", found[0]["code"], *options)


# Proton's commands, which its CLI handles; these flags are this one's.
PROTON_COMMANDS = {"connect", "config", "info", "countries", "cities"}
OWN_FLAGS = {"--json", "--check", "--user", "--stdin", "--help", "-h"}


def is_protons(words, flags):
    """Whether a command line is for Proton's CLI: one of its commands, or with its options."""
    if any(flag.split("=")[0] not in OWN_FLAGS for flag in flags):
        return True
    if not words:
        return False
    return (words[0] in PROTON_COMMANDS
            or (words[0] in ("signin", "login") and "--stdin" not in flags)
            or (words[0] == "servers" and len(words) < 2))


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    flags = [a for a in argv if a.startswith("-")]
    words = [a for a in argv if not a.startswith("-")]

    if is_protons(words, flags):
        from proton.vpn.macos import cli  # pylint: disable=import-outside-toplevel
        sys.argv = ["protonvpn", *argv]
        cli.main()
        return

    if (words[:1] == ["help"] and len(words) == 1) or (not words and {"--help", "-h"} & set(flags)):
        print(__doc__.strip())
    elif not words or words[0] == "status":
        from proton.vpn.macos import privileged  # pylint: disable=import-outside-toplevel
        current = status()
        outdated = privileged.outdated_tools()
        if outdated:
            current["outdated_tools"] = outdated
        print(json.dumps(current) if "--json" in flags else describe(current))
        if outdated and "--json" not in flags:
            print(f"Homebrew has newer {', '.join(outdated)}: run protonvpn setup to use them")
        renew_stalled_watching(current)
    elif words[0] in ("off", "disconnect", "down"):
        if status()["state"] == "Disconnected":
            print("Already disconnected")
        else:
            protonvpn("disconnect")
    elif words[0] in ("fastest", "on", "quick"):
        connect(words[1:])
    elif words[0] == "setup":
        from proton.vpn.macos import privileged  # pylint: disable=import-outside-toplevel
        if "--check" in flags:
            sys.exit(0 if privileged.is_set_up() else 1)
        user = argv[argv.index("--user") + 1] if "--user" in argv else None
        privileged.setup(user)
        # Then signs in, when it's you in a terminal rather than an app setting up as root.
        if os.geteuid() != 0 and sys.stdin.isatty() and account() is None:
            username = input("Proton username: ").strip()
            if username:
                protonvpn("signin", username)
    elif words[0] in ("signin", "login"):
        signin_from_stdin()
    elif words[0] == "account":
        current = account()
        if "--json" in flags:
            print(json.dumps(current))
        else:
            print(f"{current['username']} ({current['plan']})" if current else "Signed out")
    elif words[0] in ("signout", "logout"):
        protonvpn("signout")
    elif words[0] == "dns" and len(words) == 2:
        set_dns(words[1].lower())
    elif words[0] == "watch":
        watch()
    elif words[0] == "ip":
        current = status()
        if current["state"] != "Connected" or not current.get("ip"):
            sys.exit("protonvpn: not connected")
        print(current["ip"])
    elif words[0] == "port":
        port = status().get("port")
        if not port:
            sys.exit("protonvpn: no forwarded port (protonvpn set port-forwarding on, on a P2P server)")
        print(port)
    elif words[0] == "settings":
        current = settings()
        print(json.dumps(current) if "--json" in flags else "\n".join(f"{k}: {v}" for k, v in current.items()))
    elif words[0] == "set" and len(words) == 3:
        set_setting(*words[1:])
    elif words[0] == "city" and len(words) >= 2:
        args = " ".join(words[1:]).split()
        options = []
        while args and args[0] in MODES:
            options.append(MODES[args.pop(0)])
        protonvpn("connect", "--city", " ".join(args), *options)
    elif words[0] == "servers" and len(words) >= 2:
        modes = [w.lower() for w in words[1:-1]]
        found = match(words[-1], countries())
        cities = servers(found[0]["code"], modes) if found else []
        if "--json" in flags:
            print(json.dumps(cities))
        else:
            for city in cities:
                print(city["city"])
                for server in city["servers"]:
                    print(f"  {server['name']:<10} {server['load']:>3}%  {' '.join(server['features'])}")
    elif words[0] in ("list", "ls"):
        query = " ".join(words[1:])
        items = countries()
        if "--json" in flags:
            print(json.dumps(match(query, items)))
        else:
            for c in match(query, items):
                print(f"{c['code']}  {c['name']}  ({c['servers']} servers)")
    else:
        connect(words)


if __name__ == "__main__":  # pragma: no cover
    main()
