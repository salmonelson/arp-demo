from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
import html
from pathlib import Path
import subprocess
import sys

import demo


HOST = "127.0.0.1"
PORT = 8765
BASE_URL = f"http://{HOST}:{PORT}"
STEPS = {
    2: "Monitoring ARP i zapis ramek do PCAP",
    3: "Odtworzenie klienta z nowym MAC i wykrycie przez arpwatch",
    4: "Ustawienie statycznych wpisów ARP",
    5: "Skutek statycznego ARP po zmianie MAC",
    6: "Filtr niezatwierdzonego MAC przez nftables",
}
STEP_DETAILS = {
    2: "Uruchamia monitoring ARP i zapis PCAP, a potem wykonuje ping bazowy. "
       "W logu arpwatch pojawi się nauczone mapowanie IP–MAC.",
    3: "Odtwarza kontener klienta z tym samym IP i nowym MAC. Ping wymusza "
       "ponowne ARP; arpwatch pokazuje pełny alert o zmianie IP–MAC.",
    4: "Przypina znane MAC-i klienta i serwera do ich IP jako wpisy PERMANENT.",
    5: "Odtwarza klienta z nowym MAC-em. arpwatch wykrywa zmianę, ale statyczny "
       "wpis serwera pozostaje stary i ping nie przechodzi. Ręczna aktualizacja "
       "wpisu przywraca łączność. To pokazuje koszt statycznego ARP, nie test "
       "blokowania spoofingu. Na końcu odczytuje ramki ARP z PCAP.",
    6: "Filtruje przychodzące ogłoszenia ARP, które przypisują IP serwera "
       "do niezatwierdzonego MAC-a. Kontrolowana zmiana MAC klienta zostaje "
       "odrzucona (licznik reguły rośnie); po aktualizacji dozwolonego MAC-a "
       "ping wraca. To test filtrowania nieautoryzowanej zmiany mapowania.",
}
LAST_MESSAGE = ""
SERVICE_NAMES = {
    "victim": "Komputer klienta",
    "server": "Serwer",
    "observer": "Obserwator",
}


def collect_status():
    running_output = demo.compose(
        "ps", "--status", "running", "--services", capture=True
    )
    running = set(running_output.splitlines())
    rows = []
    for service in demo.SERVICES:
        mac = demo.get_mac(service)
        neighbors = demo.compose(
            "exec", "-T", service, "ip", "-4", "neigh", "show", "dev", "eth0",
            capture=True,
        )
        neighbor_lines = neighbors.splitlines() or ["Brak wpisów"]
        rows.append(
            "<tr>"
            f"<th scope=\"row\">{html.escape(SERVICE_NAMES[service])}"
            f"<br><small>{html.escape(service)}</small></th>"
            f"<td>{html.escape(demo.IPS[service])}</td>"
            f"<td><code>{html.escape(mac)}</code></td>"
            f"<td>{'Działa' if service in running else 'Zatrzymany'}</td>"
            "<td><code>"
            + "<br>".join(html.escape(line) for line in neighbor_lines)
            + "</code></td></tr>"
        )

    arpwatch = demo.compose(
        "exec", "-T", "server", "cat", "/tmp/arpwatch.log",
        capture=True,
        check=False,
    )
    capture = Path(__file__).resolve().parent / "captures" / "arp-observe.pcap"
    if capture.is_file():
        capture_status = f"Zapisano ({capture.stat().st_size} B)"
    else:
        capture_status = "Jeszcze nie zapisano — uruchom krok 2"

    return (
        '<section class="status"><h2>Stan urządzeń w laboratorium</h2>'
        '<p>Adres MAC to fizyczny adres interfejsu; tablica ARP pokazuje '
        'jak IP sąsiadów jest mapowane na MAC.</p>'
        '<div class="table-wrap"><table><thead><tr>'
        '<th>Urządzenie</th><th>IP</th><th>MAC</th><th>Stan</th>'
        '<th>Sąsiedzi (ARP)</th></tr></thead><tbody>'
        + "".join(rows)
        + "</tbody></table></div>"
        f"<h3>Ostatnie wpisy arpwatch</h3><pre>{html.escape(arpwatch or 'Brak wpisów')}</pre>"
        f"<p><strong>Przechwycenie ARP:</strong> {html.escape(capture_status)}</p>"
        '<p class="refresh"><a href="/">Odśwież informacje</a></p></section>'
    )


def page(message="", status=""):
    buttons = "".join(
        f'<form class="step" method="post" action="/action">'
        f'<input type="hidden" name="step" value="{number}">'
        f'<button type="submit"><strong>{label}</strong>'
        f'<span>{STEP_DETAILS[number]}</span></button></form>'
        for number, label in STEPS.items()
    )
    notice = f'<p class="notice">{html.escape(message)}</p>' if message else ""
    return f"""<!doctype html>
<html lang="pl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Laboratorium ARP — sterowanie</title>
<style>
body {{ max-width: 760px; margin: 2rem auto; padding: 0 1rem; font: 16px system-ui, sans-serif; color: #17212b; }}
h1 {{ margin-bottom: .4rem; }}
.notice {{ padding: .8rem; background: #e8f4ea; border-left: 4px solid #38834a; }}
.steps {{ display: grid; gap: .7rem; margin: 1.5rem 0; }}
button {{ width: 100%; padding: .85rem; text-align: left; font: inherit; cursor: pointer; }}
.step button {{ display: grid; gap: .35rem; }}
.step span {{ color: #485563; font-size: .92rem; font-weight: normal; }}
.status {{ margin-top: 2rem; }}
.table-wrap {{ overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; }}
th, td {{ border: 1px solid #cbd2d9; padding: .55rem; text-align: left; vertical-align: top; }}
th {{ background: #f0f3f6; }}
td code {{ overflow-wrap: anywhere; }}
pre {{ padding: .75rem; background: #f0f3f6; white-space: pre-wrap; overflow-wrap: anywhere; }}
.refresh {{ margin: .5rem 0 1.5rem; }}
</style>
</head>
<body>
{notice}
<div class="steps">{buttons}</div>
<form method="post" action="/action">
<input type="hidden" name="step" value="reset">
<button type="submit">Reset — zatrzymaj obserwację i wyczyść stan ARP</button>
</form>
{status}
</body>
</html>"""


class DemoHandler(BaseHTTPRequestHandler):
    server_version = "ARP-Demo"

    def _respond(self, status, content):
        body = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            pass

    def do_GET(self):
        if self.path != "/":
            self._respond(404, page("Nie znaleziono strony."))
            return
        if self.headers.get("Host") != f"{HOST}:{PORT}":
            self._respond(403, page("Dostęp dozwolony wyłącznie przez 127.0.0.1."))
            return
        try:
            status = collect_status()
        except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
            print(f"[WEB] Nie udało się odczytać statusu: {error}", file=sys.stderr, flush=True)
            self._respond(503, page("Nie udało się pobrać stanu; szczegóły są w terminalu."))
            return
        self._respond(200, page(LAST_MESSAGE, status))

    def do_POST(self):
        global LAST_MESSAGE
        if self.path != "/action" or self.headers.get("Host") != f"{HOST}:{PORT}":
            self._respond(403, page("Niedozwolone żądanie."))
            return
        origin = self.headers.get("Origin")
        if origin is not None and origin != BASE_URL:
            self._respond(403, page("Odrzucono żądanie z innego źródła."))
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._respond(400, page("Nieprawidłowe żądanie."))
            return
        if length < 0 or length > 4096:
            self._respond(413, page("Żądanie jest zbyt duże."))
            return

        values = parse_qs(self.rfile.read(length).decode("utf-8", errors="replace"))
        action = values.get("step", [""])[0]
        try:
            if action == "reset":
                demo.reset_demo()
                message = "Reset zakończony; wynik poleceń jest w terminalu."
            elif action.isdigit() and int(action) in STEPS:
                number = int(action)
                print(f"\n[WEB] Wybrano krok {number}: {STEPS[number]}", flush=True)
                demo.step(number)
                demo.NEXT = number % 6 + 1
                message = f"Krok {number} wykonany; wynik poleceń jest w terminalu."
            else:
                self._respond(400, page("Nieznany krok."))
                return
            LAST_MESSAGE = message
        except (
            OSError,
            RuntimeError,
            TimeoutError,
            subprocess.CalledProcessError,
            subprocess.TimeoutExpired,
        ) as error:
            print(f"[WEB] Błąd wykonania: {error}", file=sys.stderr, flush=True)
            LAST_MESSAGE = "Wystąpił błąd; szczegóły są w terminalu."
            self._respond(500, page(LAST_MESSAGE))
            return
        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def log_message(self, fmt, *args):
        return


def main():
    demo.start_lab()
    server = HTTPServer((HOST, PORT), DemoHandler)
    print(f"Panel działa: {BASE_URL}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nZamykanie panelu i sprzątanie procesów.", flush=True)
    finally:
        server.server_close()
        demo.clean_processes()


if __name__ == "__main__":
    try:
        main()
    except FileNotFoundError as error:
        print(f"Nie znaleziono wymaganej komendy: {error.filename}", file=sys.stderr)
        raise SystemExit(1) from error
    except (
        OSError,
        RuntimeError,
        TimeoutError,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
    ) as error:
        print(f"Nie udało się uruchomić panelu: {error}", file=sys.stderr)
        raise SystemExit(1) from error
