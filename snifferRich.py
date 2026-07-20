from datetime import datetime

from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP

console = Console()

# ==============================
# Statistics
# ==============================

packet_count = 0
tcp_count = 0
udp_count = 0
icmp_count = 0
other_count = 0

latest = {
    "time": "-",
    "protocol": "-",
    "src": "-",
    "dst": "-",
    "sport": "-",
    "dport": "-",
    "length": "-",
    "payload": "-"
}


# ==============================
# Dashboard
# ==============================

def create_dashboard():

    layout = Layout()

    layout.split_column(
        Layout(name="title", size=3),
        Layout(name="body")
    )

    layout["body"].split_row(
        Layout(name="stats", ratio=1),
        Layout(name="packet", ratio=2)
    )

    # Title
    title = Panel(
        "[bold cyan]📡 Live Network Packet Sniffer[/bold cyan]",
        border_style="cyan"
    )

    # Statistics Table
    stats = Table(show_header=False, box=None)

    stats.add_row("📦 Packets", str(packet_count))
    stats.add_row("[green]TCP[/green]", str(tcp_count))
    stats.add_row("[yellow]UDP[/yellow]", str(udp_count))
    stats.add_row("[magenta]ICMP[/magenta]", str(icmp_count))
    stats.add_row("[red]Other[/red]", str(other_count))

    stats_panel = Panel(
        stats,
        title="Statistics",
        border_style="green"
    )

    # Latest Packet Table
    packet = Table(show_header=False, box=None)

    packet.add_row("Time", latest["time"])
    packet.add_row("Protocol", latest["protocol"])
    packet.add_row("Source", latest["src"])
    packet.add_row("Destination", latest["dst"])
    packet.add_row("Source Port", str(latest["sport"]))
    packet.add_row("Destination Port", str(latest["dport"]))
    packet.add_row("Length", str(latest["length"]))

    payload = latest["payload"]

    if len(payload) > 80:
        payload = payload[:80] + "..."

    packet.add_row("Payload", payload)

    packet_panel = Panel(
        packet,
        title="Latest Packet",
        border_style="blue"
    )

    layout["title"].update(title)
    layout["stats"].update(stats_panel)
    layout["packet"].update(packet_panel)

    return layout


# ==============================
# Packet Processing
# ==============================

def process_packet(packet):

    global packet_count
    global tcp_count
    global udp_count
    global icmp_count
    global other_count

    packet_count += 1

    latest["time"] = datetime.now().strftime("%H:%M:%S")
    latest["length"] = f"{len(packet)} bytes"

    latest["src"] = "-"
    latest["dst"] = "-"
    latest["sport"] = "-"
    latest["dport"] = "-"
    latest["payload"] = "-"

    if packet.haslayer(IP):

        ip = packet[IP]

        latest["src"] = ip.src
        latest["dst"] = ip.dst

        if packet.haslayer(TCP):

            tcp = packet[TCP]
            tcp_count += 1

            latest["protocol"] = "[green]TCP[/green]"
            latest["sport"] = tcp.sport
            latest["dport"] = tcp.dport

        elif packet.haslayer(UDP):

            udp = packet[UDP]

            udp_count += 1

            latest["protocol"] = "[yellow]UDP[/yellow]"
            latest["sport"] = udp.sport
            latest["dport"] = udp.dport

        elif packet.haslayer(ICMP):

            icmp_count += 1
            latest["protocol"] = "[magenta]ICMP[/magenta]"

        else:

            other_count += 1
            latest["protocol"] = "[red]OTHER[/red]"

    else:

        other_count += 1
        latest["protocol"] = "[red]NON-IP[/red]"

    try:
        payload = bytes(packet.payload).hex()

        if payload:
            latest["payload"] = payload

    except Exception:
        latest["payload"] = "-"


# ==============================
# Main
# ==============================

console.clear()

console.print(
    "\n[bold cyan]Starting Packet Sniffer...[/bold cyan]"
)

console.print(
    "[green]Press CTRL+C to Stop[/green]\n"
)

try:

    with Live(create_dashboard(),
              refresh_per_second=4,
              screen=True) as live:

        def callback(pkt):
            process_packet(pkt)
            live.update(create_dashboard())

        sniff(
            prn=callback,
            store=False
        )

except KeyboardInterrupt:

    console.clear()

    console.print(
        "\n[bold red]Packet Sniffer Stopped.[/bold red]"
    )

    console.print(
        f"[cyan]Total Packets Captured:[/cyan] {packet_count}"
    )