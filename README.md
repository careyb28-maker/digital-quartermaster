# Digital Quartermaster

A passive **situational-awareness scope for your local network** — short-range AIS
for your own harbor.

It listens (never transmits) to the broadcasts every device makes on your Wi-Fi /
LAN and paints a live picture of who is aboard. Devices on your **roster** show as
green **FRIENDLY** contacts with their name. Anything not on the roster is a red
**SKUNK** — visible on the scope, but with a scrambled identity.

> It only sees devices on **your own network** (same router). Online game
> opponents, websites, and anything out on the internet are over the horizon and
> invisible to it — that's by design.

## Preview

The scope, own ship (`YOU`) at center, friendlies green, skunks red with a
scrambled id:

```
             == DIGITAL QUARTERMASTER . SCOPE ==

                        000
                 .              . S-1C0
            270      (F) Router          090
                 .        YOU        (F) My-Laptop
            . S-9F3A               .
                        180

  (F) friendly    S skunk (scrambled)    q quit
  contacts: 4   skunks: 2   03:14:07Z
```

> Prefer a moving picture? Run the demo and drop a recording in as
> `docs/scope-demo.gif` — this section renders it automatically:
>
> <!-- ![scope demo](docs/scope-demo.gif) -->

## How it works

## How it works

Every device on a LAN constantly announces itself:

- **ARP** — "who has 192.168.1.1?" — the normal chatter devices use to find each
  other. Richest source of MAC↔IP truth.
- **DHCP** — a device asking the router for an address the moment it joins, often
  carrying its hostname. Catches a contact the instant it comes aboard.

The Quartermaster taps these read-only (a raw capture socket, same as Wireshark),
checks each device's **MAC address** (its permanent hardware ID / hull number)
against `roster.json`, and classifies it FRIENDLY or SKUNK.

On the scope, position is synthesized — a laptop has no GPS:

- **Bearing** comes from the MAC, so one device always sits on the same bearing.
- **Range** is recency: heard just now = close in; going quiet = drifts outward
  and eventually drops off scope.

## Setup

```
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Show it working (no root, repeatable) — DEMO

Best way to prove it to people. Feeds synthetic contacts, so it needs no `sudo`
and no waiting:

```
.venv/bin/python quartermaster.py --demo -r roster.json
```

Two friendlies hold station near center; red skunks arrive, blink, and one opens
range. Press `q` to end the watch and print the muster (roll call).

## Run it for real

Needs root to open the capture socket. Your active interface is `en1`:

```
sudo .venv/bin/python quartermaster.py --scope -i en1 -r roster.json
```

Sits quiet until traffic arrives. To make a live demo land reliably: put your own
devices in `roster.json` (green), then have someone join the Wi-Fi from an
unrostered phone — it paints red as a SKUNK.

Classic scrolling-alert mode (no scope) is still there — just drop `--scope`.

### Light up the harbor: `--sweep`

The watch is passive, so a **silent** device won't paint until it happens to
speak — sometimes a long wait. `--sweep` pings every host in your /24 to force
them to reply, so the whole picture fills within a second or two, and repeats
every 30s to keep it lit:

```
sudo .venv/bin/python quartermaster.py --scope --sweep -i en1 -r roster.json
```

> Honest note: the passive *scope* still never transmits, but **`--sweep` does**
> — it sends pings. It is one normal ICMP echo per host (what any `ping` does),
> not stealthy. Use it on networks you're authorized to probe (yours).

## The roster

`roster.json` maps trusted MACs to names:

```json
{
  "aa:bb:cc:dd:ee:ff": "Bridge-Router",
  "11:22:33:44:55:66": "Watch-Laptop"
}
```

Find a device's MAC with `arp -a` (or your router's device list). Add it here and
restart to promote it from SKUNK to FRIENDLY.

## Keys

- `q` — secure the watch (quit) and print the end-of-watch muster.

## Ethics & scope

Run this **only on networks you own or are explicitly authorized to monitor.**
The passive watch is receive-only, but `--sweep` actively probes hosts — treat it
like any active scan and keep it to your own LAN. This is a learning /
situational-awareness tool, not a substitute for a hardened IDS.

Copy `roster.json` to `roster.local.json` and put your real device MACs there;
that file is git-ignored so your hardware IDs never get committed.

