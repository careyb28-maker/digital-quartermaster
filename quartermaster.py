#!/usr/bin/env python3
"""
Digital Quartermaster - Passive LAN situational-awareness sniffer.

Inspired by naval AIS: just as AIS passively receives an MMSI + position from
every surface contact to build a tactical picture, this tool passively receives
ARP and DHCP broadcasts to build a picture of every IP/MAC on the local segment.

Contacts whose MAC is not in the Master Contact Log are flagged as "Skunks"
(unknown contacts) and raise a high-visibility terminal alert.

Runs read-only: it never transmits, injects, or probes. It only listens.
Requires root/administrator privileges to open a raw capture socket.
"""

from __future__ import annotations

import argparse
import concurrent.futures as futures
import json
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from scapy.all import ARP, DHCP, BOOTP, Ether, conf, get_if_addr, sniff


# --- ANSI colors for the high-visibility alert -----------------------------

class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    GREEN = "\033[92m"
    CYAN = "\033[96m"
    ON_RED = "\033[41m"


def _stamp() -> str:
    """UTC timestamp, ISO-ish, second resolution — like an AIS report time."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


# --- Contact model ----------------------------------------------------------

@dataclass
class Contact:
    """A single node observed on the segment (one MAC = one hull)."""
    mac: str
    ips: set[str] = field(default_factory=set)
    first_seen: str = field(default_factory=_stamp)
    last_seen: str = field(default_factory=_stamp)
    last_epoch: float = field(default_factory=time.time)  # for range-by-recency
    hits: int = 0
    hostname: str | None = None  # learned from DHCP requests when available

    def sighting(self, ip: str | None) -> None:
        self.last_seen = _stamp()
        self.last_epoch = time.time()
        self.hits += 1
        if ip:
            self.ips.add(ip)


# --- The Quartermaster -------------------------------------------------------

class Quartermaster:
    """
    Maintains the Master Contact Log and evaluates every observed contact
    against the roster of friendly MACs.
    """

    def __init__(self, roster_path: Path | None = None):
        # friendly_macs: known-good hulls, keyed by lowercased MAC.
        self.friendly_macs: dict[str, str] = {}   # mac -> friendly label
        # contacts: everything we've actually seen this session.
        self.contacts: dict[str, Contact] = {}
        # skunks: MACs we've already alerted on (so we alert once, not per-packet).
        self.alerted_skunks: set[str] = set()
        # Guards contacts/alerted_skunks: the sniffer writes from one thread
        # while the scope reads from another.
        self._lock = threading.RLock()
        # What to do when a fresh skunk appears. Classic mode prints a banner;
        # the scope swaps this out to feed its on-screen ticker instead.
        self.on_skunk = self._skunk_alert
        self.roster_path = roster_path
        if roster_path:
            self.load_roster(roster_path)

    # -- roster (Master Contact Log of *friendlies*) --

    def load_roster(self, path: Path) -> None:
        """
        Load friendly MACs from a JSON file: { "aa:bb:cc:dd:ee:ff": "Bridge-AP", ... }
        Missing file is fine — you start with an empty ocean.
        """
        if not path.exists():
            print(f"{C.YELLOW}[QM] No roster at {path}; starting with an empty log.{C.RESET}")
            return
        data = json.loads(path.read_text())
        self.friendly_macs = {k.lower(): v for k, v in data.items()}
        print(f"{C.GREEN}[QM] Loaded {len(self.friendly_macs)} friendly contacts "
              f"from {path}.{C.RESET}")

    def is_friendly(self, mac: str) -> bool:
        return mac.lower() in self.friendly_macs

    def enroll(self, mac: str, label: str = "unlabeled") -> None:
        """Promote a MAC to the friendly roster (in-memory)."""
        self.friendly_macs[mac.lower()] = label

    # -- ingestion --

    def observe(self, mac: str, ip: str | None, source: str,
                hostname: str | None = None) -> None:
        """
        Record a sighting and classify it. This is the single choke point every
        parsed packet flows through, regardless of protocol.
        """
        mac = mac.lower()
        if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return  # placeholder / broadcast source addresses carry no contact

        fire = False
        with self._lock:
            contact = self.contacts.get(mac)
            if contact is None:
                contact = Contact(mac=mac)
                self.contacts[mac] = contact
            contact.sighting(ip)
            if hostname and not contact.hostname:
                contact.hostname = hostname

            # Unknown MAC -> Skunk. Alert once per contact per session.
            if not self.is_friendly(mac) and mac not in self.alerted_skunks:
                self.alerted_skunks.add(mac)
                fire = True

        # Fire the alert outside the lock so a slow handler can't stall capture.
        if fire:
            self.on_skunk(contact, source)

    def snapshot(self) -> list[dict]:
        """Thread-safe copy of the current picture, for the scope to render."""
        now = time.time()
        with self._lock:
            return [
                {
                    "mac": c.mac,
                    "ips": sorted(c.ips),
                    "age": now - c.last_epoch,
                    "hits": c.hits,
                    "hostname": c.hostname,
                    "friendly": self.is_friendly(c.mac),
                    "label": self.friendly_macs.get(c.mac),
                }
                for c in self.contacts.values()
            ]

    # -- alerting --

    def _skunk_alert(self, contact: Contact, source: str) -> None:
        ip = sorted(contact.ips)[0] if contact.ips else "unknown"
        bar = "=" * 62
        print(
            f"\n{C.ON_RED}{C.BOLD} SKUNK {C.RESET}"
            f"{C.RED}{C.BOLD} UNKNOWN CONTACT DETECTED{C.RESET}\n"
            f"{C.RED}{bar}{C.RESET}\n"
            f"  {C.BOLD}Time :{C.RESET} {contact.last_seen}\n"
            f"  {C.BOLD}MAC  :{C.RESET} {C.YELLOW}{contact.mac}{C.RESET}\n"
            f"  {C.BOLD}IP   :{C.RESET} {C.YELLOW}{ip}{C.RESET}\n"
            f"  {C.BOLD}Via  :{C.RESET} {source}"
            + (f"\n  {C.BOLD}Host :{C.RESET} {contact.hostname}" if contact.hostname else "")
            + f"\n{C.RED}{bar}{C.RESET}",
            flush=True,
        )


# --- Scapy packet parsing ----------------------------------------------------

def _dhcp_hostname(pkt) -> str | None:
    """Pull the client hostname (option 12) out of a DHCP packet, if present."""
    if not pkt.haslayer(DHCP):
        return None
    for opt in pkt[DHCP].options:
        if isinstance(opt, tuple) and opt[0] == "hostname":
            val = opt[1]
            return val.decode(errors="replace") if isinstance(val, bytes) else str(val)
    return None


def make_handler(qm: Quartermaster):
    """Build the per-packet callback bound to a given Quartermaster."""

    def handle(pkt) -> None:
        # ARP: richest source of MAC<->IP truth on a LAN.
        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            # hwsrc/psrc are the sender's real MAC + claimed IP.
            qm.observe(mac=arp.hwsrc, ip=arp.psrc, source="ARP")
            return

        # DHCP: catches nodes the moment they join, before they ARP much.
        if pkt.haslayer(BOOTP):
            eth_src = pkt[Ether].src if pkt.haslayer(Ether) else pkt[BOOTP].chaddr
            client_ip = pkt[BOOTP].ciaddr if pkt[BOOTP].ciaddr != "0.0.0.0" else None
            qm.observe(
                mac=eth_src,
                ip=client_ip,
                source="DHCP",
                hostname=_dhcp_hostname(pkt),
            )
            return

    return handle


def run(iface: str | None, roster: Path | None, bpf: str) -> None:
    qm = Quartermaster(roster_path=roster)
    print(f"{C.CYAN}{C.BOLD}== Digital Quartermaster ON WATCH =={C.RESET}")
    print(f"{C.CYAN}Interface:{C.RESET} {iface or 'default'}   "
          f"{C.CYAN}Filter:{C.RESET} {bpf}")
    print(f"{C.CYAN}Listening (passive)... Ctrl-C to secure the watch.{C.RESET}\n")

    try:
        sniff(
            iface=iface,
            filter=bpf,
            prn=make_handler(qm),
            store=False,      # don't hoard packets in RAM; we're a live picture
        )
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print(f"{C.RED}[QM] Permission denied. Raw capture needs root "
              f"(try: sudo {sys.argv[0]}).{C.RESET}")
        return

    _muster(qm)


def run_scope(iface: str | None, roster: Path | None, bpf: str,
              demo: bool = False, sweep: bool = False) -> None:
    """Live PPI display. In demo mode we feed synthetic contacts (no root)."""
    import scope as scope_mod  # local import: only the scope path needs curses

    qm = Quartermaster(roster_path=roster)
    stop = threading.Event()
    events: deque = deque(maxlen=20)
    # Redirect skunk alerts to the on-screen ticker instead of stdout.
    qm.on_skunk = lambda c, source: events.append((c.mac, source, c.last_seen))

    if demo:
        threading.Thread(target=_demo_feed, args=(qm, stop),
                         daemon=True).start()
    else:
        if sweep:
            threading.Thread(target=_wake_sweep, args=(iface, stop),
                             daemon=True).start()
        def _sniff() -> None:
            try:
                sniff(iface=iface, filter=bpf, prn=make_handler(qm),
                      store=False, stop_filter=lambda p: stop.is_set())
            except PermissionError:
                stop.set()  # bail the UI; we report it after teardown below

        threading.Thread(target=_sniff, daemon=True).start()

    try:
        scope_mod.Scope(qm, events, stop, demo=demo).run()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()

    if not demo and not qm.contacts:
        print(f"{C.RED}[QM] No packets captured. Raw capture needs root "
              f"(try: sudo {sys.argv[0]} --scope -i {iface or 'en0'}).{C.RESET}")
    _muster(qm)


def _wake_sweep(iface: str | None, stop: threading.Event,
                interval: float = 30.0) -> None:
    """
    ACTIVE, opt-in: ping every host in the local /24 so silent devices are
    forced to ARP-reply and paint on the scope. Repeats on `interval` to keep
    the picture lit. Unlike the passive watch, this transmits.
    """
    try:
        my_ip = get_if_addr(iface or conf.iface)
    except Exception:
        my_ip = None
    if not my_ip or my_ip == "0.0.0.0":
        return  # no usable address on this interface; nothing to sweep

    base = my_ip.rsplit(".", 1)[0]
    hosts = [f"{base}.{i}" for i in range(1, 255)]
    # macOS uses -t (timeout secs); most Linux ping uses -W (secs).
    tflag = "-t" if sys.platform == "darwin" else "-W"

    def ping(host: str) -> None:
        try:
            subprocess.run(["ping", "-c", "1", tflag, "1", host],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=2)
        except Exception:
            pass

    while not stop.is_set():
        with futures.ThreadPoolExecutor(max_workers=64) as pool:
            pool.map(ping, hosts)
        if stop.wait(interval):
            break


def _demo_feed(qm: Quartermaster, stop: threading.Event) -> None:
    """
    Synthesize a believable picture so the scope can be demonstrated with no
    root and no waiting: friendlies hold station near center while skunks
    arrive, blink, then some open range.
    """
    friendlies = [
        ("aa:bb:cc:dd:ee:ff", "192.168.1.1"),   # Bridge-Router (in roster)
        ("11:22:33:44:55:66", "192.168.1.20"),  # Watch-Laptop  (in roster)
    ]
    skunks = [
        ("de:ad:be:ef:00:11", "192.168.1.44", "Guest-iPhone", 4.0, True),
        ("fa:ce:b0:0c:12:34", "192.168.1.88", None,           9.0, False),
        ("c0:ff:ee:15:60:0d", "192.168.1.99", "esp-sensor",  16.0, False),
    ]
    t0 = time.time()
    while not stop.is_set():
        now = time.time() - t0
        # Keep friendlies fresh (near center).
        for mac, ip in friendlies:
            qm.observe(mac=mac, ip=ip, source="DEMO")
        # Introduce skunks on a schedule; "drifting" ones stop refreshing.
        for mac, ip, host, appear_at, drifts in skunks:
            if now >= appear_at and not (drifts and now > appear_at + 8):
                qm.observe(mac=mac, ip=ip, source="DEMO/ARP", hostname=host)
        stop.wait(2.0)


def _muster(qm: Quartermaster) -> None:
    """End-of-watch report."""
    print(f"\n{C.CYAN}{C.BOLD}== END OF WATCH — MUSTER =={C.RESET}")
    print(f"Total contacts logged: {len(qm.contacts)}   "
          f"Skunks flagged: {len(qm.alerted_skunks)}")
    for mac, c in sorted(qm.contacts.items()):
        tag = f"{C.GREEN}FRIENDLY{C.RESET}" if qm.is_friendly(mac) else f"{C.RED}SKUNK{C.RESET}"
        ips = ", ".join(sorted(c.ips)) or "-"
        print(f"  [{tag}] {mac}  ips={ips}  hits={c.hits}"
              + (f"  host={c.hostname}" if c.hostname else ""))


def main() -> None:
    p = argparse.ArgumentParser(description="Digital Quartermaster — passive LAN watch.")
    p.add_argument("-i", "--iface", help="Interface to listen on (default: Scapy's default).")
    p.add_argument("-r", "--roster", type=Path,
                   help="JSON file of friendly MACs {mac: label}.")
    p.add_argument("-f", "--filter", default="arp or (udp and (port 67 or port 68))",
                   help="BPF capture filter.")
    p.add_argument("--scope", action="store_true",
                   help="Live radar-style display instead of scrolling alerts.")
    p.add_argument("--demo", action="store_true",
                   help="Scope with synthetic contacts (no root, for demos/testing).")
    p.add_argument("--sweep", action="store_true",
                   help="ACTIVE: ping the local /24 to light up silent devices "
                        "(transmits; repeats every 30s). Scope only.")
    args = p.parse_args()

    if args.scope or args.demo:
        run_scope(iface=args.iface, roster=args.roster, bpf=args.filter,
                  demo=args.demo, sweep=args.sweep)
    else:
        run(iface=args.iface, roster=args.roster, bpf=args.filter)


if __name__ == "__main__":
    main()
