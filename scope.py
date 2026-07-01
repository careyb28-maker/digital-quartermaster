#!/usr/bin/env python3
"""
Terminal PPI ("scope") for the Digital Quartermaster.

Draws a radar-style plot of every contact on the segment, own ship at center.

Because network devices carry no position (a laptop has no GPS), we synthesize
a *stable* plot the way a fire-control tech would read a scope:

  * BEARING is derived from the MAC hash, so one hull always sits on the same
    bearing line — you learn the picture by shape, not by luck.
  * RANGE is recency: a contact heard just now paints close in; as it goes
    quiet its blip opens range (drifts outward) and finally drops off scope.

Friendlies paint green with their name. Skunks paint red with a scrambled
tag (S-xxxx) — you can see the contact, but its identity is garbled.

Pure stdlib (curses). Read-only: it renders a Quartermaster, never touches
the wire.
"""

from __future__ import annotations

import curses
import hashlib
import math
import threading
import time
from collections import deque

# Range model (seconds).
FADE_SECONDS = 45.0    # a contact reaches the outer ring after this much silence
DROP_SECONDS = 300.0   # after this, it falls off the scope entirely


def bearing_of(mac: str) -> float:
    """Stable 0-359 bearing for a MAC, so a hull always plots on one line."""
    h = int(hashlib.sha1(mac.encode()).hexdigest(), 16)
    return h % 360


def scrambled_tag(mac: str) -> str:
    """A visible-but-garbled identity for an unknown contact."""
    h = hashlib.sha1(mac.encode()).hexdigest()[:4].upper()
    return f"S-{h}"


def friendly_name(row: dict) -> str:
    """Best human name for a rostered contact."""
    return row["label"] or row["hostname"] or row["mac"][-8:]


def _range_fraction(age: float) -> float:
    """0.0 (close/just-heard) .. 1.0 (outer ring/going quiet)."""
    return max(0.0, min(age / FADE_SECONDS, 1.0))


class Scope:
    """Owns the curses screen and paints the picture on a timer."""

    def __init__(self, qm, events: deque, stop: threading.Event, demo: bool = False):
        self.qm = qm
        self.events = events          # recent skunk sightings for the ticker
        self.stop = stop
        self.demo = demo

    def run(self) -> None:
        # wrapper guarantees the terminal is restored even if we crash.
        curses.wrapper(self._loop)

    # -- render loop --

    def _loop(self, stdscr) -> None:
        curses.curs_set(0)
        stdscr.nodelay(True)
        stdscr.timeout(500)  # ms; also paces the redraw
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_GREEN, -1)   # friendly
        curses.init_pair(2, curses.COLOR_RED, -1)     # skunk
        curses.init_pair(3, curses.COLOR_CYAN, -1)    # own ship / chrome
        curses.init_pair(4, curses.COLOR_YELLOW, -1)  # labels / rings

        while not self.stop.is_set():
            ch = stdscr.getch()
            if ch in (ord("q"), ord("Q")):
                self.stop.set()
                break
            try:
                self._paint(stdscr)
            except curses.error:
                # Almost always a write at the screen edge; ignore and repaint.
                pass

    def _paint(self, stdscr) -> None:
        stdscr.erase()
        rows, cols = stdscr.getmaxyx()
        if rows < 12 or cols < 40:
            stdscr.addstr(0, 0, "Terminal too small — enlarge the window.")
            stdscr.refresh()
            return

        title = "== DIGITAL QUARTERMASTER . SCOPE =="
        if self.demo:
            title += "  [DEMO]"
        stdscr.addstr(0, max(0, (cols - len(title)) // 2), title,
                      curses.color_pair(3) | curses.A_BOLD)

        cx, cy = cols // 2, rows // 2
        maxr = min(cy - 2, (cx - 2) // 2)  # radius in row-units; x scaled x2

        self._draw_rings(stdscr, cx, cy, maxr)
        self._draw_bearings(stdscr, cx, cy, maxr)

        # Own ship at center.
        stdscr.addstr(cy, cx - 1, "YOU", curses.color_pair(3) | curses.A_BOLD)

        skunks = 0
        contacts = self.qm.snapshot()
        for row in contacts:
            if not row["friendly"]:
                skunks += 1
            if row["age"] > DROP_SECONDS:
                continue  # off scope
            self._plot(stdscr, row, cx, cy, maxr)

        self._draw_footer(stdscr, rows, cols, len(contacts), skunks)
        stdscr.refresh()

    # -- pieces --

    def _draw_rings(self, stdscr, cx, cy, maxr) -> None:
        attr = curses.color_pair(3) | curses.A_DIM
        for frac in (0.5, 1.0):
            r = maxr * frac
            for deg in range(0, 360, 6):
                t = math.radians(deg)
                x = cx + int(round(r * 2 * math.sin(t)))
                y = cy - int(round(r * math.cos(t)))
                try:
                    stdscr.addch(y, x, ".", attr)
                except curses.error:
                    pass

    def _draw_bearings(self, stdscr, cx, cy, maxr) -> None:
        attr = curses.color_pair(4)
        ticks = {0: "000", 90: "090", 180: "180", 270: "270"}
        for deg, txt in ticks.items():
            t = math.radians(deg)
            x = cx + int(round((maxr + 1) * 2 * math.sin(t)))
            y = cy - int(round((maxr + 1) * math.cos(t)))
            try:
                stdscr.addstr(max(0, y), max(0, x - 1), txt, attr)
            except curses.error:
                pass

    def _plot(self, stdscr, row, cx, cy, maxr) -> None:
        t = math.radians(bearing_of(row["mac"]))
        r = 2 + _range_fraction(row["age"]) * (maxr - 2)
        x = cx + int(round(r * 2 * math.sin(t)))
        y = cy - int(round(r * math.cos(t)))

        if row["friendly"]:
            mark, name, attr = "F", friendly_name(row), curses.color_pair(1) | curses.A_BOLD
        else:
            mark, name = "S", scrambled_tag(row["mac"])
            attr = curses.color_pair(2) | curses.A_BOLD
            # Fresh skunks blink to catch the eye.
            if row["age"] < 6:
                attr |= curses.A_BLINK

        try:
            stdscr.addstr(y, x, mark, attr)
            stdscr.addstr(y, x + 2, name[:14], attr)
        except curses.error:
            pass

    def _draw_footer(self, stdscr, rows, cols, n_contacts, n_skunks) -> None:
        stamp = time.strftime("%H:%M:%SZ", time.gmtime())
        legend = "(F) friendly   S skunk (scrambled)   q quit"
        counts = f"contacts: {n_contacts}   skunks: {n_skunks}   {stamp}"

        last = ""
        if self.events:
            mac, source, seen = self.events[-1]
            last = f"LAST SKUNK: {scrambled_tag(mac)} via {source} @ {seen}"

        try:
            stdscr.addstr(rows - 3, 0, counts[:cols - 1],
                          curses.color_pair(3) | curses.A_BOLD)
            if last:
                stdscr.addstr(rows - 2, 0, last[:cols - 1],
                              curses.color_pair(2) | curses.A_BOLD)
            stdscr.addstr(rows - 1, 0, legend[:cols - 1], curses.color_pair(4))
        except curses.error:
            pass
