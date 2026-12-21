import os
import re
import shlex
import subprocess
import sys
import time


SERVICES = ("victim", "server", "observer")
IPS = {"victim": "172.28.0.20", "server": "172.28.0.30", "observer": "172.28.0.40"}
MACS = {}
NEXT = 1


def display_command(args):
    if args and args[0] == "exec":
        exec_args = list(args[1:])
        while exec_args and exec_args[0] in ("-T", "-i", "-t", "-it"):
            exec_args.pop(0)
        if exec_args:
            exec_args.pop(0)
        return shlex.join(exec_args)
    return shlex.join(["docker", "compose", *args])


def compose(*args, capture=False, check=True):
    command = ["docker", "compose", *args]
    session = os.environ.get("ARP_DEMO_TMUX_SESSION")
    if session and not capture and len(args) >= 4 and args[0] == "exec":
        service = args[2]
        pane = os.environ.get(f"ARP_DEMO_PANE_{service.upper()}")
        if pane:
            command = ["docker", "compose", "exec", service, *args[3:]]
            print("$ " + display_command(args), flush=True)
            marker = f"__ARP_DEMO_DONE_{int(time.time() * 1000000)}__"
            command_line = (
                shlex.join(command)
                + f"; __arp_demo_rc=$?; printf '\\n{marker}:%s\\n' \"$__arp_demo_rc\""
            )
            subprocess.run(
                ["tmux", "send-keys", "-t", pane, command_line, "Enter"],
                check=True,
                stdin=subprocess.DEVNULL,
            )
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                output = subprocess.run(
                    ["tmux", "capture-pane", "-p", "-t", pane],
                    check=True,
                    capture_output=True,
                    text=True,
                    stdin=subprocess.DEVNULL,
                ).stdout
                for line in reversed(output.splitlines()):
                    if line.startswith(marker + ":"):
                        return_code = int(line.partition(":")[2])
                        if check and return_code:
                            raise subprocess.CalledProcessError(return_code, command)
                        return ""
                time.sleep(0.1)
            raise subprocess.TimeoutExpired(command, 120)

    if not capture:
        print("$ " + display_command(args), flush=True)
    result = subprocess.run(
        command, text=True, capture_output=capture, stdin=subprocess.DEVNULL
    )
    if not capture and result.stdout:
        print(result.stdout, end="")
    if not capture and result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    if check and result.returncode:
        raise subprocess.CalledProcessError(result.returncode, command)
    return result.stdout.strip() if capture else ""


def remote(service, *args):
    compose("exec", "-T", service, *args)


def get_mac(service):
    return compose("exec", "-T", service, "cat", "/sys/class/net/eth0/address", capture=True)


def start_lab():
    result = subprocess.run(
        ["docker", "compose", "ps", "--status", "running", "--services"],
        text=True,
        capture_output=True,
        stdin=subprocess.DEVNULL,
    )
    running = set(result.stdout.split())
    if not set(SERVICES).issubset(running):
        print("Uruchamiam środowisko: docker compose up -d --build")
        compose("up", "-d", "--build")
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        ready = subprocess.run(
            ["docker", "compose", "exec", "-T", "server", "ip", "link",
             "show", "dev", "eth0"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if ready.returncode == 0:
            break
        time.sleep(1)
    else:
        raise TimeoutError(
            "Interfejs serwera nie był gotowy po 60 s. Sprawdź: docker compose ps"
        )
    for service in SERVICES:
        MACS[service] = get_mac(service)


def clean_processes():
    for service, pid_files in (
        ("server", "/tmp/arpwatch.pid"),
        ("observer", "/tmp/tcpdump.pid"),
    ):
        remote(
            service, "sh", "-c",
            f"for f in {pid_files}; do "
            "if [ -f \"$f\" ]; then "
            "pid=$(cat \"$f\"); kill \"$pid\" 2>/dev/null || true; "
            "wait \"$pid\" 2>/dev/null || true; rm -f \"$f\"; fi; done",
        )
    clear_arp_guard()


def clear_arp_guard():
    for service in ("victim", "server"):
        tables = compose(
            "exec", "-T", service, "nft", "list", "tables", capture=True
        )
        if "table arp arp_guard" in tables.splitlines():
            remote(service, "nft", "delete", "table", "arp", "arp_guard")


def add_arp_guard_rule(service, claimed_ip, allowed_mac):
    remote(
        service, "nft", "add", "rule", "arp", "arp_guard", "input",
        "arp", "saddr", "ip", claimed_ip,
        "arp", "saddr", "ether", "!=", allowed_mac, "counter", "drop",
    )


def install_arp_guard():
    for service, peer_ip, peer_mac in (
        ("victim", IPS["server"], MACS["server"]),
        ("server", IPS["victim"], MACS["victim"]),
    ):
        remote(service, "nft", "add", "table", "arp", "arp_guard")
        remote(
            service, "nft", "add", "chain", "arp", "arp_guard", "input",
            "{ type filter hook input priority 0; policy accept; }",
        )
        add_arp_guard_rule(service, peer_ip, peer_mac)
        remote(service, "nft", "list", "chain", "arp", "arp_guard", "input")


def restart_arpwatch():
    remote(
        "server", "sh", "-c",
        "if [ -f /tmp/arpwatch.pid ]; then "
        "pid=$(cat /tmp/arpwatch.pid); kill \"$pid\" 2>/dev/null || true; "
        "wait \"$pid\" 2>/dev/null || true; rm -f /tmp/arpwatch.pid; fi; "
        ": > /tmp/arpwatch.log; "
        "arpwatch -d -i eth0 -f /var/lib/arpwatch/arp.dat "
        ">/tmp/arpwatch.log 2>&1 & echo $! >/tmp/arpwatch.pid",
    )
    time.sleep(1)


def show_neighbors(service):
    remote(service, "ip", "-4", "neigh", "show", "dev", "eth0")


def reset_demo():
    global NEXT
    clean_processes()
    remote("victim", "sh", "-c",
           "ip neigh del 172.28.0.30 dev eth0 2>/dev/null || true; "
           "ip neigh flush dev eth0")
    remote("server", "sh", "-c",
           "ip neigh del 172.28.0.20 dev eth0 2>/dev/null || true; "
           "ip neigh flush dev eth0")
    remote("server", "sh", "-c",
           ": > /var/lib/arpwatch/arp.dat; rm -f /tmp/arpwatch.log")
    remote("observer", "sh", "-c", "rm -f /tmp/tcpdump.log")
    remote("observer", "sh", "-c", "rm -f /captures/arp-observe.pcap")
    NEXT = 1


def recreate_victim_with_new_mac(preserve_static_mapping=False):
    old_mac = MACS["victim"]
    if not preserve_static_mapping:
        remote("server", "sh", "-c",
               "ip neigh del 172.28.0.20 dev eth0 2>/dev/null || true; "
               "ip neigh flush dev eth0")
    compose("up", "-d", "--no-deps", "--force-recreate", "victim")

    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            new_mac = get_mac("victim")
        except subprocess.CalledProcessError:
            time.sleep(1)
            continue
        if new_mac != old_mac:
            MACS["victim"] = new_mac
            victim_pane = os.environ.get("ARP_DEMO_PANE_VICTIM")
            if os.environ.get("ARP_DEMO_TMUX_SESSION") and victim_pane:
                subprocess.run(
                    [
                        "tmux", "respawn-pane", "-k", "-t", victim_pane,
                        "docker compose exec -it victim bash",
                    ],
                    check=True,
                    stdin=subprocess.DEVNULL,
                )
            return old_mac, new_mac
        time.sleep(1)
    raise TimeoutError("Odtworzony kontener klienta nie otrzymał nowego adresu MAC.")


def wait_for_arpwatch_event(pattern):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        event = compose(
            "exec", "-T", "server", "grep", "-E", pattern,
            "/tmp/arpwatch.log", capture=True, check=False,
        )
        if event:
            return
        time.sleep(0.25)
    raise TimeoutError("arpwatch nie zgłosił oczekiwanej zmiany w ciągu 10 s.")


def step(number):
    if number == 2:
        clean_processes()
        remote(
            "server", "sh", "-c",
            ": > /tmp/arpwatch.log; : > /var/lib/arpwatch/arp.dat",
        )
        remote("observer", "sh", "-c", "rm -f /tmp/tcpdump.log /captures/arp-observe.pcap")
    elif number in (1, 3, 4, 5, 6):
        clear_arp_guard()
    if number in (3, 4, 5):
        restart_arpwatch()

    if number == 1:
        print("\n[1] Stan bazowy i prawdziwe adresy MAC")
        remote("victim", "ping", "-c", "1", IPS["server"])
        for service in ("victim", "server"):
            print(f"{service}: MAC {MACS[service]}")
            show_neighbors(service)
    elif number == 2:
        print("\n[2] Pasywne wykrywanie i zapis wyłącznie ramek ARP")
        remote("server", "sh", "-c",
               "ip neigh del 172.28.0.20 dev eth0 2>/dev/null || true; "
               "ip neigh flush dev eth0")
        remote("victim", "sh", "-c",
               "ip neigh del 172.28.0.30 dev eth0 2>/dev/null || true; "
               "ip neigh flush dev eth0")
        remote("server", "sh", "-c",
               "arpwatch -d -i eth0 -f /var/lib/arpwatch/arp.dat >/tmp/arpwatch.log 2>&1 & echo $! >/tmp/arpwatch.pid")
        remote("observer", "sh", "-c",
               "rm -f /captures/arp-observe.pcap; "
               "tcpdump -i eth0 -U -w /captures/arp-observe.pcap arp "
               ">/tmp/tcpdump.log 2>&1 & echo $! >/tmp/tcpdump.pid")
        time.sleep(2)
        remote("server", "ping", "-c", "1", IPS["victim"])
        time.sleep(2)
        remote("server", "sh", "-c", "cat /tmp/arpwatch.log")
    elif number == 3:
        print("\n[3] Odtworzenie klienta z nowym MAC i wykrycie przez arpwatch")
        old_mac, new_mac = recreate_victim_with_new_mac()
        print(f"MAC klienta zmienił się: {old_mac} -> {new_mac}")
        remote("server", "ip", "neigh", "flush", "dev", "eth0")
        remote("server", "ping", "-c", "1", IPS["victim"])
        wait_for_arpwatch_event("changed ethernet address|flip flop")
        remote("server", "cat", "/tmp/arpwatch.log")
    elif number == 4:
        print("\n[4] Obrona: statyczne wpisy sąsiadów")
        remote("victim", "ip", "neigh", "replace", IPS["server"], "lladdr", MACS["server"],
               "dev", "eth0", "nud", "permanent")
        remote("server", "ip", "neigh", "replace", IPS["victim"], "lladdr", MACS["victim"],
               "dev", "eth0", "nud", "permanent")
        show_neighbors("victim")
        show_neighbors("server")
    elif number == 5:
        print("\n[5] Skutek statycznego ARP po legalnej zmianie MAC klienta")
        old_mac, new_mac = recreate_victim_with_new_mac(preserve_static_mapping=True)
        print(f"MAC klienta zmienił się: {old_mac} -> {new_mac}")
        remote(
            "victim", "sh", "-c",
            "if ping -c 1 -W 1 172.28.0.30; then "
            "echo 'BŁĄD: ping przeszedł mimo nieaktualnego statycznego wpisu.' >&2; "
            "exit 1; "
            "else echo 'Oczekiwane: brak odpowiedzi, serwer nadal wysyła na stary MAC.'; fi",
        )
        wait_for_arpwatch_event("changed ethernet address|flip flop")
        remote("server", "cat", "/tmp/arpwatch.log")
        neighbors = compose(
            "exec", "-T", "server", "ip", "-4", "neigh", "show", "dev", "eth0",
            capture=True,
        )
        if f"{IPS['victim']} lladdr {old_mac} PERMANENT" not in neighbors:
            raise RuntimeError("Statyczny wpis serwera nie pozostał przy starym MAC.")
        show_neighbors("server")
        print("Ręcznie aktualizuję statyczny wpis na nowy, wykryty MAC.")
        remote("server", "ip", "neigh", "replace", IPS["victim"], "lladdr", new_mac,
               "dev", "eth0", "nud", "permanent")
        remote("server", "ping", "-c", "1", IPS["victim"])
        show_neighbors("server")
        remote("observer", "sh", "-c",
               "if [ -f /tmp/tcpdump.pid ]; then "
               "kill -INT \"$(cat /tmp/tcpdump.pid)\"; sleep 1; "
               "rm -f /tmp/tcpdump.pid; fi; "
               "tcpdump -nn -e -r /captures/arp-observe.pcap arp")
    elif number == 6:
        print("\n[6] Ochrona nftables: filtr nieznanego MAC dla adresu serwera")
        remote("victim", "sh", "-c",
               "ip neigh del 172.28.0.30 dev eth0 2>/dev/null || true; "
               "ip neigh flush dev eth0")
        remote("server", "sh", "-c",
               "ip neigh del 172.28.0.20 dev eth0 2>/dev/null || true; "
               "ip neigh flush dev eth0")
        remote("server", "ping", "-c", "1", IPS["victim"])
        remote("victim", "ping", "-c", "1", IPS["server"])
        install_arp_guard()

        print("Odtwarzam klienta z nowym MAC-em; reguła serwera nadal ufa staremu.")
        old_mac, new_mac = recreate_victim_with_new_mac()
        print(f"MAC klienta zmienił się: {old_mac} -> {new_mac}")
        remote(
            "server", "sh", "-c",
            "if ping -c 1 -W 1 172.28.0.20; then "
            "echo 'BŁĄD: komunikacja przeszła przy niezatwierdzonym MAC.' >&2; "
            "exit 1; "
            "else echo 'Oczekiwane: nftables odrzucił ARP z nowym MAC-em.'; fi",
        )
        rules = compose(
            "exec", "-T", "server", "nft", "list", "chain",
            "arp", "arp_guard", "input", capture=True,
        )
        if not re.search(r"counter packets [1-9][0-9]*", rules):
            raise RuntimeError("Licznik nftables nie potwierdził odrzucenia ARP.")
        remote("server", "nft", "list", "chain", "arp", "arp_guard", "input")

        print("Aktualizuję dozwolone mapowanie po potwierdzeniu nowego MAC-a.")
        remote("server", "nft", "flush", "chain", "arp", "arp_guard", "input")
        add_arp_guard_rule("server", IPS["victim"], new_mac)
        remote("server", "ip", "neigh", "flush", "dev", "eth0")
        remote("server", "ping", "-c", "1", IPS["victim"])
        show_neighbors("server")
        remote("server", "nft", "list", "chain", "arp", "arp_guard", "input")


def main():
    global NEXT
    try:
        start_lab()
        print("\nDemonstrator defensywny ARP — 1-6: krok, Enter: następny, r: reset, q: koniec.")
        while True:
            try:
                choice = input(f"[{NEXT}] > ").strip().lower()
            except EOFError:
                print("\nKoniec wejścia; sprzątam procesy.")
                break
            if choice == "q":
                break
            if choice == "r":
                reset_demo()
                print("Reset zakończony.")
                continue
            if choice == "":
                choice = str(NEXT)
            if choice not in tuple(str(i) for i in range(1, 7)):
                print("Wybierz 1-6, Enter, r albo q.")
                continue
            NEXT = int(choice)
            step(NEXT)
            NEXT = NEXT % 6 + 1
    finally:
        try:
            clean_processes()
        except (subprocess.CalledProcessError, FileNotFoundError):
            print("Nie udało się posprzątać procesów w kontenerach.", file=sys.stderr)
        session = os.environ.get("ARP_DEMO_TMUX_SESSION")
        if session:
            subprocess.run(
                ["tmux", "kill-session", "-t", session],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )


if __name__ == "__main__":
    try:
        main()
    except FileNotFoundError as error:
        print(f"Nie znaleziono wymaganej komendy: {error.filename}", file=sys.stderr)
        raise SystemExit(1) from error
    except subprocess.CalledProcessError as error:
        print(
            f"Polecenie zakończyło się kodem {error.returncode}: "
            f"{shlex.join(error.cmd)}",
            file=sys.stderr,
        )
        raise SystemExit(1) from error
    except (TimeoutError, subprocess.TimeoutExpired) as error:
        print(f"Błąd oczekiwania na usługę: {error}", file=sys.stderr)
        raise SystemExit(1) from error
