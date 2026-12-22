#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AttackPath Analyzer - a single-file tkinter app.

Run it:      python attackpath.py
Options:     --size 1366x768      --algorithm astar

A corporate network is a directed graph: every device is a node, every edge is
one step an attacker can take. A step costs 0.6 * difficulty + 0.4 * (10 * (1 -
probability)), so a cheap step is one that is easy and likely to work.

The window draws the graph, replays four searches over it, counts what each one
opened, and lets you click a device to lock it and see the cheapest attack
recomputed around the lock.

Everything lives in this file: the network data, the search algorithms, the
geometry, the Arabic shaping and the tkinter interface. Standard library only.
"""

import argparse
import heapq
import math
import sys
import time
import tkinter as tk
import tkinter.font as tkfont
import unicodedata
from collections import deque

# --------------------------------------------------------------------------
# Network data: 18 devices, 48 possible steps, internet -> crown jewels.
# --------------------------------------------------------------------------
NODES = [
    ("INTERNET", "Internet", "internet"),
    ("WEB", "Public Web Server", "dmz"),
    ("VPN", "VPN Gateway", "dmz"),
    ("MAIL", "Mail Server", "dmz"),
    ("DNS", "DNS Server", "dmz"),
    ("SALES", "Sales Laptop", "internal"),
    ("HRWS", "HR Workstation", "internal"),
    ("DEVSVR", "Dev Server", "internal"),
    ("CI", "CI/CD Server", "internal"),
    ("JUMP", "Jump Host", "internal"),
    ("ITWS", "IT Admin Workstation", "internal"),
    ("FILESRV", "File Server", "internal"),
    ("MON", "Monitoring Server", "internal"),
    ("DBSRV", "Database Server", "internal"),
    ("ERP", "ERP Server", "internal"),
    ("DC", "Domain Controller", "internal"),
    ("BACKUP", "Backup Server", "internal"),
    ("CORE", "Core Database", "crown"),
]

EDGES = [
    ("INTERNET", "WEB", 3, 0.2), ("INTERNET", "VPN", 1, 0.3),
    ("INTERNET", "MAIL", 4, 0.2), ("INTERNET", "DNS", 1, 0.6),
    ("INTERNET", "SALES", 1, 0.5), ("WEB", "DEVSVR", 2, 0.25),
    ("WEB", "MON", 2, 0.15), ("WEB", "DBSRV", 5, 0.15),
    ("WEB", "CI", 4, 0.15), ("VPN", "JUMP", 1, 0.3),
    ("VPN", "ITWS", 3, 0.15), ("VPN", "FILESRV", 1, 0.4),
    ("VPN", "CI", 2, 0.2), ("MAIL", "HRWS", 1, 0.35),
    ("MAIL", "ERP", 2, 0.15), ("MAIL", "ITWS", 2, 0.2),
    ("MAIL", "MON", 2, 0.2), ("DNS", "VPN", 1, 0.5),
    ("DNS", "WEB", 1, 0.3), ("SALES", "FILESRV", 1, 0.35),
    ("SALES", "HRWS", 1, 0.25), ("SALES", "VPN", 2, 0.25),
    ("HRWS", "FILESRV", 2, 0.2), ("HRWS", "ITWS", 2, 0.15),
    ("HRWS", "ERP", 3, 0.25), ("JUMP", "ITWS", 1, 0.45),
    ("MON", "ITWS", 1, 0.45), ("MON", "JUMP", 1, 0.35),
    ("ITWS", "FILESRV", 1, 0.3), ("ITWS", "ERP", 3, 0.2),
    ("DBSRV", "ERP", 2, 0.25), ("ITWS", "DC", 2, 0.15),
    ("ITWS", "BACKUP", 2, 0.2), ("CI", "DC", 5, 0.2),
    ("CI", "BACKUP", 5, 0.15), ("JUMP", "DC", 6, 0.25),
    ("JUMP", "BACKUP", 6, 0.15), ("FILESRV", "BACKUP", 2, 0.2),
    ("FILESRV", "DC", 7, 0.15), ("DEVSVR", "DC", 7, 0.25),
    ("DEVSVR", "BACKUP", 6, 0.2), ("DBSRV", "DC", 3, 0.15),
    ("DBSRV", "BACKUP", 5, 0.25), ("ERP", "DC", 4, 0.2),
    ("ERP", "CORE", 8, 0.15), ("DC", "CORE", 1, 0.2),
    ("DC", "BACKUP", 2, 0.2), ("BACKUP", "CORE", 1, 0.45),
]

START, TARGET = "INTERNET", "CORE"
KINDS = {
    "internet": "إنترنت",
    "dmz": "منطقة معزولة",
    "internal": "شبكة داخلية",
    "crown": "هدف حاسم",
}


def step_cost(difficulty, probability):
    """Cost of one attack step: lower means easier for the attacker."""
    return round(0.6 * difficulty + 0.4 * (10.0 * (1.0 - probability)), 2)


class Network:
    """Directed graph of devices plus the adjacency table the searches use."""

    def __init__(self, nodes, edges, start=START, target=TARGET):
        self.nodes = {n[0]: n for n in nodes}
        self.order = [n[0] for n in nodes]
        self.edges = [e for e in edges]
        self.start, self.target = start, target
        self.adj = {n: [] for n in self.order}
        self.edge_cost = {}
        for src, dst, difficulty, probability in self.edges:
            cost = step_cost(difficulty, probability)
            self.adj[src].append((dst, cost))
            self.edge_cost[(src, dst)] = cost

    def successors(self, node):
        return self.adj[node]

    def cost(self, src, dst):
        return self.edge_cost[(src, dst)]

    def path_cost(self, path):
        return round(sum(self.cost(a, b) for a, b in zip(path, path[1:])), 2)

    def label(self, node):
        return self.nodes[node][1]

    def kind(self, node):
        return self.nodes[node][2]

    def without(self, removed):
        """Copy of the network with one device deleted (patch analysis)."""
        nodes = [self.nodes[n] for n in self.order if n != removed]
        edges = [e for e in self.edges if removed not in (e[0], e[1])]
        return Network(nodes, edges, self.start, self.target)

    def __len__(self):
        return len(self.nodes)


# --------------------------------------------------------------------------
# Search algorithms. Each records the order in which it opened devices, so the
# window can replay the real run one device per frame.
# --------------------------------------------------------------------------
class Result:
    def __init__(self, name, path=None, expanded=0, dead_ends=0, trace=None,
                 dead_end_nodes=None):
        self.name = name
        self.path = path
        self.expanded = expanded
        self.dead_ends = dead_ends
        self.trace = trace or []
        self.dead_end_nodes = dead_end_nodes or []

    def cost(self, net):
        return None if self.path is None else net.path_cost(self.path)

    @property
    def hops(self):
        return None if self.path is None else len(self.path) - 1


def rebuild(parent, node):
    path = [node]
    while parent[path[-1]] is not None:
        path.append(parent[path[-1]])
    return list(reversed(path))


def bfs(net):
    """Breadth-first: the shallowest attack, cost ignored."""
    res = Result("BFS")
    queue = deque([net.start])
    parent = {net.start: None}
    while queue:
        node = queue.popleft()
        res.expanded += 1
        res.trace.append(node)
        if node == net.target:
            res.path = rebuild(parent, net.target)
            return res
        for nxt, _cost in net.successors(node):
            if nxt not in parent:
                parent[nxt] = node
                queue.append(nxt)
    return res


def dfs_paths(net, max_depth=5):
    """Every simple attack path with at most `max_depth` steps."""
    found = []

    def walk(node, path, visited):
        if node == net.target:
            found.append(list(path))
            return
        if len(path) - 1 >= max_depth:
            return
        for nxt, _cost in net.successors(node):
            if nxt not in visited:
                visited.add(nxt)
                path.append(nxt)
                walk(nxt, path, visited)
                path.pop()
                visited.remove(nxt)

    walk(net.start, [net.start], {net.start})
    return found


def dfs(net, max_depth=5):
    """Depth-first: the first complete path it stumbles on, plus the count."""
    paths = dfs_paths(net, max_depth)
    res = Result("DFS")
    res.path = paths[0] if paths else None
    res.expanded = len(paths)
    return res


def greedy(net):
    """Greedy best-first: opens whatever looks cheapest next. Walks into walls."""
    def score(node):
        if node == net.target:
            return 0.0
        costs = [c for _nxt, c in net.successors(node)]
        return round(min(costs), 2) if costs else 0.0

    res = Result("Greedy")
    counter = 0
    frontier = [(score(net.start), counter, net.start, None)]
    parent = {net.start: None}
    opened = {net.start}
    while frontier:
        _s, _c, node, par = heapq.heappop(frontier)
        res.expanded += 1
        res.trace.append(node)
        if par is not None:
            parent[node] = par
        if node == net.target:
            res.path = rebuild(parent, net.target)
            return res
        fresh = [(nxt, c) for nxt, c in net.successors(node) if nxt not in opened]
        if not fresh:
            res.dead_ends += 1
            res.dead_end_nodes.append(node)
            continue
        for nxt, _cost in fresh:
            opened.add(nxt)
            counter += 1
            heapq.heappush(frontier, (score(nxt), counter, nxt, node))
    return res


def astar(net, h):
    """A*: f = g + h, where g is the real cost walked so far."""
    res = Result("A*")
    counter = 0
    frontier = [(h(net.start), counter, 0.0, net.start)]
    best = {net.start: 0.0}
    parent = {net.start: None}
    closed = set()
    while frontier:
        _f, _c, g, node = heapq.heappop(frontier)
        if node in closed:
            continue
        closed.add(node)
        res.expanded += 1
        res.trace.append(node)
        if node == net.target:
            res.path = rebuild(parent, net.target)
            return res
        for nxt, cost in net.successors(node):
            if nxt in closed:
                continue
            new_g = round(g + cost, 2)
            if new_g < best.get(nxt, float("inf")):
                best[nxt] = new_g
                parent[nxt] = node
                counter += 1
                heapq.heappush(frontier, (round(new_g + h(nxt), 2), counter, new_g, nxt))
    return res


def dijkstra(net):
    """A* with h = 0: the reference answer for the cheapest attack."""
    out = astar(net, lambda _node: 0.0)
    return Result("Dijkstra", out.path, out.expanded, out.dead_ends, out.trace,
                  out.dead_end_nodes)


def hops_to_target(net):
    """Hop distance from every device to the target (reverse BFS, no costs)."""
    reverse = {n: [] for n in net.order}
    for src, dst, _d, _p in net.edges:
        reverse[dst].append(src)
    dist = {net.target: 0}
    queue = deque([net.target])
    while queue:
        node = queue.popleft()
        for prev in reverse[node]:
            if prev not in dist:
                dist[prev] = dist[node] + 1
                queue.append(prev)
    return dist


def heuristic(net):
    """h(n) = cheapest step x hops left, plus the cheapest step into the target.

    Counting one hop less in the first term keeps the estimate admissible and
    consistent, so A* still returns the cheapest path.
    """
    min_edge = min((step_cost(d, p) for _s, _t, d, p in net.edges), default=0.0)
    last_step = min((step_cost(d, p) for _s, t, d, p in net.edges if t == net.target),
                    default=0.0)
    left = hops_to_target(net)

    def h(node):
        k = left.get(node)
        if k is None:
            return float("inf")
        if k == 0:
            return 0.0
        return round(min_edge * (k - 1) + last_step, 2)

    return h


def cheapest_cost(net):
    res = dijkstra(net)
    return res.cost(net) if res.path else None


def patch_rows(net):
    """Remove each device in turn, recompute the cheapest attack, rank the win."""
    before = cheapest_cost(net)
    rows = []
    for node in net.order:
        if node in (net.start, net.target):
            continue
        after = cheapest_cost(net.without(node))
        delta = None if after is None else round(after - before, 2)
        rows.append((-(delta if delta is not None else 1e9), node, delta))
    rows.sort()
    return before, [(net.label(node), delta) for _rank, node, delta in rows]


ALGORITHMS = {
    "bfs": ("اتساع أول", "BFS"),
    "dfs": ("عمق أول", "DFS"),
    "greedy": ("أفضل جشع", "Greedy"),
    "astar": ("أفضل تقدير", "A*"),
    "dijkstra": ("دايكسترا", "Dijkstra"),
}
BUTTONS = ["bfs", "dfs", "greedy", "astar"]
DFS_DEPTH = 5


# --------------------------------------------------------------------------
# Arabic shaping. Tk 8.6 draws what it is given strictly left to right, so the
# letters are joined and reordered here and the renderer only has to draw
# Arabic Presentation Forms in visual order. (Extracted from the project's
# arabic_text module; the tables and rules are unchanged.)
# --------------------------------------------------------------------------
TATWEEL = "\u0640"
LAM = "\u0644"

# Letters that join only to the letter before them (they take isolated / final).
_R_JOIN = set("\u0627\u0623\u0625\u0622\u062f\u0630\u0631\u0632\u0648\u0624\u0629\u0649")
# The hamza on its own never joins.
_U_JOIN = set("\u0621")

_ALEFS = set("\u0622\u0623\u0625\u0627")  # آ أ إ ا

# char -> (isolated, final, initial, medial); None where the form does not exist
_FORMS = {
    "\u0621": ("\ufe80", None, None, None),            # ء
    "\u0622": ("\ufe81", "\ufe82", None, None),        # آ
    "\u0623": ("\ufe83", "\ufe84", None, None),        # أ
    "\u0624": ("\ufe85", "\ufe86", None, None),        # ؤ
    "\u0625": ("\ufe87", "\ufe88", None, None),        # إ
    "\u0626": ("\ufe89", "\ufe8a", "\ufe8b", "\ufe8c"),  # ئ
    "\u0627": ("\ufe8d", "\ufe8e", None, None),        # ا
    "\u0628": ("\ufe8f", "\ufe90", "\ufe91", "\ufe92"),  # ب
    "\u0629": ("\ufe93", "\ufe94", None, None),        # ة
    "\u062a": ("\ufe95", "\ufe96", "\ufe97", "\ufe98"),  # ت
    "\u062b": ("\ufe99", "\ufe9a", "\ufe9b", "\ufe9c"),  # ث
    "\u062c": ("\ufe9d", "\ufe9e", "\ufe9f", "\ufea0"),  # ج
    "\u062d": ("\ufea1", "\ufea2", "\ufea3", "\ufea4"),  # ح
    "\u062e": ("\ufea5", "\ufea6", "\ufea7", "\ufea8"),  # خ
    "\u062f": ("\ufea9", "\ufeaa", None, None),        # د
    "\u0630": ("\ufeab", "\ufeac", None, None),        # ذ
    "\u0631": ("\ufead", "\ufeae", None, None),        # ر
    "\u0632": ("\ufeaf", "\ufeb0", None, None),        # ز
    "\u0633": ("\ufeb1", "\ufeb2", "\ufeb3", "\ufeb4"),  # س
    "\u0634": ("\ufeb5", "\ufeb6", "\ufeb7", "\ufeb8"),  # ش
    "\u0635": ("\ufeb9", "\ufeba", "\ufebb", "\ufebc"),  # ص
    "\u0636": ("\ufebd", "\ufebe", "\ufebf", "\ufec0"),  # ض
    "\u0637": ("\ufec1", "\ufec2", "\ufec3", "\ufec4"),  # ط
    "\u0638": ("\ufec5", "\ufec6", "\ufec7", "\ufec8"),  # ظ
    "\u0639": ("\ufec9", "\ufeca", "\ufecb", "\ufecc"),  # ع
    "\u063a": ("\ufecd", "\ufece", "\ufecf", "\ufed0"),  # غ
    "\u0641": ("\ufed1", "\ufed2", "\ufed3", "\ufed4"),  # ف
    "\u0642": ("\ufed5", "\ufed6", "\ufed7", "\ufed8"),  # ق
    "\u0643": ("\ufed9", "\ufeda", "\ufedb", "\ufedc"),  # ك
    "\u0644": ("\ufedd", "\ufede", "\ufedf", "\ufee0"),  # ل
    "\u0645": ("\ufee1", "\ufee2", "\ufee3", "\ufee4"),  # م
    "\u0646": ("\ufee5", "\ufee6", "\ufee7", "\ufee8"),  # ن
    "\u0647": ("\ufee9", "\ufeea", "\ufeeb", "\ufeec"),  # ه
    "\u0648": ("\ufeed", "\ufeee", None, None),        # و
    "\u0649": ("\ufeef", "\ufef0", None, None),        # ى
    "\u064a": ("\ufef1", "\ufef2", "\ufef3", "\ufef4"),  # ي
}

# alef -> (lam-alef isolated, lam-alef final)
_LAM_ALEF = {
    "\u0622": ("\ufef5", "\ufef6"),
    "\u0623": ("\ufef7", "\ufef8"),
    "\u0625": ("\ufef9", "\ufefa"),
    "\u0627": ("\ufefb", "\ufefc"),
}

_MIRROR = {
    "(": ")", ")": "(", "[": "]", "]": "[", "{": "}", "}": "{",
    "<": ">", ">": "<", "\u00ab": "\u00bb", "\u00bb": "\u00ab",
}


def _joining_type(ch: str) -> str:
    """D = joins both ways, R = joins only backwards, U = never joins."""
    if ch == TATWEEL:
        return "C"
    if ch in _U_JOIN:
        return "U"
    if ch in _R_JOIN:
        return "R"
    if ch in _FORMS:
        return "D"
    return "U"


def _is_mark(ch: str) -> bool:
    """Harakat, Quranic marks and the like: transparent for joining."""
    if ch == TATWEEL:
        return False
    o = ord(ch)
    if 0x0610 <= o <= 0x061A or 0x064B <= o <= 0x065F or 0x0670 == o:
        return True
    if 0x06D6 <= o <= 0x06ED:
        return True
    if 0x08D3 <= o <= 0x08FF:
        return True
    return unicodedata.category(ch) in ("Mn", "Me")


def _is_arabic(ch: str) -> bool:
    o = ord(ch)
    if 0x0660 <= o <= 0x0669 or 0x06F0 <= o <= 0x06F9:   # Arabic-Indic digits
        return False                                     # stay left-to-right
    return (0x0600 <= o <= 0x06FF or 0x0750 <= o <= 0x077F
            or 0x08A0 <= o <= 0x08FF or 0xFB50 <= o <= 0xFDFF
            or 0xFE70 <= o <= 0xFEFF)


def _tokens(text: str):
    """Split into runs: ("ar"|"sp"|"other", substring), preserving order."""
    out = []
    for ch in text:
        kind = "sp" if ch.isspace() else ("ar" if _is_arabic(ch) else "other")
        if out and out[-1][0] == kind:
            out[-1] = (kind, out[-1][1] + ch)
        else:
            out.append((kind, ch))
    return out


def _items(run: str):
    """Break an Arabic run into letter items, resolving lam-alef and marks."""
    items = []
    i = 0
    n = len(run)
    while i < n:
        ch = run[i]
        if _is_mark(ch):
            i += 1                       # transparent, and dropped
            continue
        if ch == LAM and i + 1 < n and run[i + 1] in _ALEFS:
            items.append({"kind": "ligature", "alef": run[i + 1], "jt": "R"})
            i += 2
            continue
        jt = _joining_type(ch)
        if jt in ("D", "R"):
            items.append({"kind": "letter", "ch": ch, "jt": jt})
        else:
            items.append({"kind": "raw", "ch": ch, "jt": jt})
        i += 1
    return items


def _shape_run(run: str) -> str:
    """One Arabic run, logical order in, visual order out."""
    items = _items(run)
    glyphs = []
    for idx, it in enumerate(items):
        prev_jt = items[idx - 1]["jt"] if idx else None
        next_jt = items[idx + 1]["jt"] if idx + 1 < len(items) else None
        joins_prev = it["jt"] in ("D", "R") and prev_jt in ("D", "C")
        joins_next = it["jt"] == "D" and next_jt in ("D", "R", "C")

        if it["kind"] == "ligature":
            isolated, final = _LAM_ALEF[it["alef"]]
            glyph = final if joins_prev else isolated
        elif it["kind"] == "letter":
            isolated, final, initial, medial = _FORMS[it["ch"]]
            if joins_prev and joins_next and medial:
                glyph = medial
            elif joins_prev and final:
                glyph = final
            elif joins_next and initial:
                glyph = initial
            else:
                glyph = isolated
        else:
            glyph = it["ch"]
        glyphs.append(glyph)
    glyphs.reverse()
    return "".join(glyphs)


def _shape_other(run: str) -> str:
    """A Latin / digit run: keep its own order, mirror bare brackets."""
    if any(ch.isalnum() for ch in run):
        return run
    return "".join(_MIRROR.get(ch, ch) for ch in run)


ENABLED = True      # set False if a future Tk build starts shaping Arabic itself


def shape(text: str) -> str:
    """Return `text` ready to be drawn left-to-right by a renderer with no bidi.

    Pure-Arabic input comes back shaped and in visual order. Input with no
    Arabic is returned unchanged. Already-shaped input is returned unchanged.
    """
    if not ENABLED or not text:
        return text
    if any(0xFE70 <= ord(ch) <= 0xFEFF for ch in text):
        return text                       # already shaped: leave alone
    tokens = _tokens(text)
    if not any(kind == "ar" for kind, _ in tokens):
        return text
    pieces = []
    for kind, sub in tokens:
        if kind == "ar":
            pieces.append(_shape_run(sub))
        elif kind == "other":
            pieces.append(_shape_other(sub))
        else:
            pieces.append(sub)
    pieces.reverse()                      # right-to-left paragraph
    return "".join(pieces)

# --------------------------------------------------------------------------
# Palette. Dark navy surfaces, cyan for opened devices, gold for the cheapest
# route around the locks, green for the final path, red for locked devices and
# dead ends. Device kinds keep their own hue so the graph reads at a glance.
# --------------------------------------------------------------------------
BG = "#0B1B2B"
CANVAS_TOP, CANVAS_BOTTOM = "#0E2135", "#07131E"
PANEL, PANEL_RAISED = "#10263A", "#16324A"
TOOLBAR, STATUS = "#0D2135", "#091725"
BORDER, BORDER_SOFT, GRID = "#22405C", "#18334A", "#12293D"
INK, INK_DIM, MUTED, ON_ACCENT = "#E8F2FA", "#B9CEDF", "#8299AD", "#04121E"
ACCENT, GOLD, GREEN, RED = "#7FD7FF", "#F5C451", "#2FD27A", "#FF5C5C"
EDGE = "#27465F"
LOCKED_FILL, LOCKED_CROSS, LOCKED_TEXT = "#141E2B", "#C24E55", "#AFC2D2"
KIND_COLOUR = {"internet": "#5B9DFF", "dmz": "#FF9F45",
               "internal": "#3FD0C9", "crown": "#C08BFF"}


def _rgb(colour):
    colour = colour.lstrip("#")
    return tuple(int(colour[i:i + 2], 16) for i in (0, 2, 4))


def blend(front, back, amount):
    """Mix `amount` of `front` into `back` (0 = back, 1 = front)."""
    a, b = _rgb(front), _rgb(back)
    amount = max(0.0, min(1.0, amount))
    return "#%02X%02X%02X" % tuple(int(round(b[i] + (a[i] - b[i]) * amount))
                                   for i in range(3))


# --------------------------------------------------------------------------
# Geometry. Everything is a pure function of (width, height, network), so a
# resize only has to recompute numbers and repaint.
# --------------------------------------------------------------------------
def clamp(value, low, high):
    return max(low, min(high, value))


def metrics(width, height):
    """The window chrome: toolbar, canvas, side panel, status bar."""
    pad = clamp(round(width * 0.007), 6, 12)
    toolbar_h = clamp(round(height * 0.072), 52, 74)
    status_h = clamp(round(height * 0.032), 22, 30)
    panel_w = clamp(round(width * 0.265), 300, 440)
    cx, cy = pad, toolbar_h + pad
    cw = width - panel_w - 2 * pad
    ch = height - toolbar_h - status_h - 2 * pad
    return {"pad": pad,
            "toolbar": (0, 0, width, toolbar_h),
            "canvas": (cx, cy, cw, ch),
            "panel": (cx + cw + pad, cy, panel_w, ch),
            "status": (0, height - status_h, width, status_h),
            "font_ui": int(clamp(round(height / 68), 10, 16))}


def text_width(text, size, bold=False, arabic=False):
    """Deterministic width estimate, good enough for layout and fitting."""
    if arabic:
        return (len(text) * (0.72 if bold else 0.66) + 0.4) * size
    factor = 0.60 if bold else 0.56
    total = 0.0
    for ch in text:
        if ch in "WM@%":
            total += factor * 1.18
        elif ch in "iljI.,;:'|!()[] ":
            total += factor * 0.55
        elif ch.isupper():
            total += factor * 1.06
        else:
            total += factor
    return total * size


def wrap_label(label, max_chars=15):
    """Wrap a device name onto at most two lines, splitting between words."""
    if len(label) <= max_chars or " " not in label:
        return [label]
    words = label.split(" ")
    best, best_score = [label], None
    for i in range(1, len(words)):
        left, right = " ".join(words[:i]), " ".join(words[i:])
        score = max(len(left), len(right))
        if best_score is None or score < best_score:
            best, best_score = [left, right], score
    return best


class Box:
    __slots__ = ("id", "label", "kind", "lines", "cx", "cy", "x0", "y0", "x1", "y1")

    def __init__(self, node, label, kind, lines, cx, cy, w, h):
        self.id, self.label, self.kind, self.lines = node, label, kind, lines
        self.cx, self.cy = cx, cy
        self.x0, self.y0, self.x1, self.y1 = cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2

    def contains(self, px, py):
        return self.x0 <= px <= self.x1 and self.y0 <= py <= self.y1


def _tiers(net):
    """Column index per device: hop distance from the start, target last."""
    dist = {net.start: 0}
    queue = [net.start]
    while queue:
        node = queue.pop(0)
        for nxt, _c in net.successors(node):
            if nxt not in dist:
                dist[nxt] = dist[node] + 1
                queue.append(nxt)
    for node in net.order:
        dist.setdefault(node, max(dist.values(), default=0) + 1)
    dist[net.target] = max(dist.values()) + 1
    return dist


def _columns(net, tiers):
    """Group devices by column, then order each column by edge barycentre."""
    columns = [[] for _ in range(max(tiers.values()) + 1)]
    for node in net.order:
        columns[tiers[node]].append(node)
    for col in columns:
        col.sort()

    def crossings(cols):
        total = 0
        for left, right in zip(cols, cols[1:]):
            li = {n: i for i, n in enumerate(left)}
            ri = {n: i for i, n in enumerate(right)}
            pairs = [(li[e[0]], ri[e[1]]) for e in net.edges if e[0] in li and e[1] in ri]
            for i in range(len(pairs)):
                for j in range(i + 1, len(pairs)):
                    if (pairs[i][0] - pairs[j][0]) * (pairs[i][1] - pairs[j][1]) < 0:
                        total += 1
        return total

    best, best_score = [list(c) for c in columns], crossings(columns)
    for sweep in range(4):
        forward = sweep % 2 == 0
        order = range(1, len(columns)) if forward else range(len(columns) - 2, -1, -1)
        for index in order:
            ref = columns[index - 1] if forward else columns[index + 1]
            position = {n: i for i, n in enumerate(ref)}

            def key(node, _pos=position, _fwd=forward):
                if _fwd:
                    anchors = [_pos[n] for n, _c in net.successors(node) if n in _pos]
                else:
                    anchors = [_pos[e[0]] for e in net.edges
                               if e[1] == node and e[0] in _pos]
                return (sum(anchors) / len(anchors)) if anchors else -1.0

            columns[index].sort(key=key)
        score = crossings(columns)
        if score < best_score:
            best, best_score = [list(c) for c in columns], score
    return best


def _cubic(p0, p1, p2, p3, steps=24):
    out = []
    for i in range(steps + 1):
        t = i / steps
        u = 1 - t
        out.append((u * u * u * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0]
                    + t * t * t * p3[0],
                    u * u * u * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1]
                    + t * t * t * p3[1]))
    return out


def _quad(p0, p1, p2, steps=24):
    out = []
    for i in range(steps + 1):
        t = i / steps
        u = 1 - t
        out.append((u * u * p0[0] + 2 * u * t * p1[0] + t * t * p2[0],
                    u * u * p0[1] + 2 * u * t * p1[1] + t * t * p2[1]))
    return out


def _hits(points, boxes, pad=3.0):
    for box in boxes:
        for x, y in points:
            if box.x0 - pad <= x <= box.x1 + pad and box.y0 - pad <= y <= box.y1 + pad:
                return True
    return False


def _arrow(points):
    tip = points[-1]
    back = points[-2] if len(points) > 1 else (tip[0] - 1, tip[1])
    dx, dy = tip[0] - back[0], tip[1] - back[1]
    length = math.hypot(dx, dy) or 1.0
    ux, uy = dx / length, dy / length
    base = (tip[0] - ux * 9.0, tip[1] - uy * 9.0)
    nx, ny = -uy * 4.2, ux * 4.2
    return [tip, (base[0] + nx, base[1] + ny), (base[0] - nx, base[1] - ny)]


class Layout:
    def __init__(self, metrics_, boxes, routes, legend, fonts):
        self.metrics = metrics_
        self.boxes = boxes
        self.routes = routes          # (src, dst, points, arrow)
        self.legend = legend          # (kind swatches, state lines)
        self.fonts = fonts

    def box_at(self, px, py):
        for box in self.boxes.values():
            if box.contains(px, py):
                return box
        return None


def build_layout(width, height, net):
    m = metrics(width, height)
    cx, cy, cw, ch = m["canvas"]
    font_ui = m["font_ui"]
    margin = clamp(round(cw * 0.030), 14, 40)
    legend_h = clamp(round(ch * 0.100), 40, 64)
    top = cy + legend_h + 4
    bottom = cy + ch - 6

    tiers = _tiers(net)
    columns = _columns(net, tiers)
    count = len(columns)

    # Largest node font whose boxes still fit across the canvas.
    gap = clamp(round(cw * 0.030), 22, 48)
    node_font = clamp(round(ch / 50), 9, 15)
    while True:
        wrapped = {n: wrap_label(net.label(n)) for n in net.order}
        longest = max(len(line) for lines in wrapped.values() for line in lines)
        box_w = text_width("M" * longest, node_font) + 26
        if node_font <= 7 or count * box_w + (count - 1) * gap <= cw - 2 * margin:
            break
        node_font -= 1

    step = (cw - 2 * margin - box_w) / max(1, count - 1)
    boxes = {}
    for index, column in enumerate(columns):
        if not column:
            continue
        centre_x = cx + margin + box_w / 2 + index * step
        pitch = (bottom - top) / len(column)
        box_h = clamp(min(node_font * 2.6 + 8, pitch - 8), node_font * 2.0, pitch - 6)
        for slot, node in enumerate(column):
            centre_y = top + pitch * (slot + 0.5)
            boxes[node] = Box(node, net.label(node), net.kind(node), wrapped[node],
                              centre_x, centre_y, box_w, box_h)

    # Same-column edges arc out into the gutter; the rest get a bow that misses
    # the boxes standing between their ends.
    gap_after = {}
    for index, column in enumerate(columns):
        if not column:
            continue
        right = boxes[column[0]].x1
        nxt = next((boxes[n].x0 for col in columns[index + 1:] for n in col if n in boxes),
                   None)
        gap_after[index] = (nxt - right) if nxt is not None else 60.0
    same_total = {}
    for src, dst, _d, _p in net.edges:
        if tiers[src] == tiers[dst]:
            same_total[tiers[src]] = same_total.get(tiers[src], 0) + 1

    routes = []
    seen = {}
    for src, dst, _d, _p in net.edges:
        a, b = boxes[src], boxes[dst]
        ta, tb = tiers[src], tiers[dst]
        if tb > ta:
            p0, p3 = (a.x1, a.cy), (b.x0, b.cy)
            dx = p3[0] - p0[0]
            bows = [0.0, -1.0, 1.0, -2.0, 2.0] if tb - ta > 1 else [0.0]
            points = []
            for bow in bows:
                c1 = (p0[0] + dx * 0.42, p0[1] + bow * 18)
                c2 = (p3[0] - dx * 0.42, p3[1] + bow * 18)
                points = _cubic(p0, c1, c2, p3)
                blockers = [bx for bx in boxes.values()
                            if bx.id not in (src, dst) and p0[0] < bx.cx < p3[0]]
                if not _hits(points, blockers):
                    break
        elif tb == ta:
            k = seen.get(ta, 0)
            seen[ta] = k + 1
            total = max(1, same_total.get(ta, 1))
            reach = max(6.0, min(34.0, gap_after.get(ta, 60.0) - 5.0))
            offset = reach * (k + 1) / (total + 1)
            points = _quad((a.x1, a.cy), (a.x1 + 2 * offset, (a.cy + b.cy) / 2),
                           (b.x1, b.cy))
        else:
            points = _quad((a.x0, a.cy), (a.x0 - 26, (a.cy + b.cy) / 2), (b.x0, b.cy))
        routes.append((src, dst, points, _arrow(points)))

    # Legend: device kinds on the first row, search states on the second.
    row1 = cy + legend_h * 0.32
    row2 = cy + legend_h * 0.74
    kinds, lx = [], cx + margin
    for kind in ("internet", "dmz", "internal", "crown"):
        shaped = shape(KINDS[kind])
        kinds.append((kind, shaped, lx, row1))
        lx += text_width(shaped, font_ui, arabic=True) + 44
    states, lx = [], cx + margin
    for name, colour in (("تم فتحه", ACCENT), ("المسار النهائي", GREEN),
                         ("طريق مسدود", RED), ("محجوب", LOCKED_CROSS)):
        shaped = shape(name)
        states.append((shaped, colour, lx, row2))
        lx += text_width(shaped, font_ui, arabic=True) + 42
    legend = (kinds, states)
    fonts = {"ui": font_ui, "node": node_font, "small": max(8, font_ui - 2)}
    return Layout(m, boxes, routes, legend, fonts)


def rounded(x0, y0, x1, y1, r, steps=8):
    """Flat coordinate list for a rounded rectangle, corners swept in arcs."""
    r = max(0.0, min(r, (x1 - x0) / 2.0, (y1 - y0) / 2.0))
    if r <= 0.5:
        return [x0, y0, x1, y0, x1, y1, x0, y1]
    pts = []
    for cx, cy, start in ((x1 - r, y1 - r, 0.0), (x0 + r, y1 - r, 90.0),
                          (x0 + r, y0 + r, 180.0), (x1 - r, y0 + r, 270.0)):
        for i in range(steps + 1):
            a = math.radians(start + 90.0 * i / steps)
            pts.extend((cx + r * math.cos(a), cy + r * math.sin(a)))
    return pts


# --------------------------------------------------------------------------
# Application state: runs a search, replays it one device per frame, tracks
# the locked devices and the cheapest attack that is left.
# --------------------------------------------------------------------------
FRAME_MS = 170          # animation speed, one device per frame
NOTICE_MS = 4000
PATCH_ROWS_SHOWN = 7


def search(net, key):
    if key == "bfs":
        return bfs(net)
    if key == "dfs":
        return dfs(net, DFS_DEPTH)
    if key == "greedy":
        return greedy(net)
    if key == "astar":
        return astar(net, heuristic(net))
    return dijkstra(net)


class Analyzer:
    def __init__(self, net):
        self.net = net
        self.base = cheapest_cost(net)
        self.locked = set()
        self.reference = {k: search(net, k) for k in ALGORITHMS}
        self.paths = dfs_paths(net, DFS_DEPTH)
        self.attack = {"cost": self.base, "path": None, "delta": 0.0}
        self.patch = []
        self.reset()
        self.recompute()

    # -- lifecycle -----------------------------------------------------
    def reset(self):
        self.key = None
        self.result = None
        self.run_net = self.net
        self.frames = []
        self.revealed = 0
        self.running = False
        self.done = False
        self.elapsed = 0.0
        self._t0 = 0.0

    def run(self, key):
        net = self.effective()
        self.key = key
        self.run_net = net
        self.result = search(net, key)
        self.frames = self._frames(net, self.result, key)
        self.revealed = 0
        self.running = True
        self.done = False
        self.elapsed = 0.0
        self._t0 = time.perf_counter()

    def step(self):
        """Advance the animation by one device. True while still running."""
        if not self.running:
            return False
        self.revealed += 1
        self.elapsed = time.perf_counter() - self._t0
        if self.revealed >= len(self.frames):
            self.revealed = len(self.frames)
            self.running = False
            self.done = True
            return False
        return True

    def _frames(self, net, result, key):
        """The device order to replay, with the running cost at each step."""
        if key == "dfs" or not result.trace:
            if key == "dfs":
                order, seen = [], set()
                for path in self.paths:
                    for node in path:
                        if node not in seen:
                            seen.add(node)
                            order.append(node)
                trace = order
            else:
                trace = list(result.path or [])
        else:
            trace = list(result.trace)
        frames, revealed = [], []
        g = {net.start: 0.0}
        hops = {net.start: 0}
        for node in trace:
            if node not in g:
                best = None
                for prev in revealed:
                    if prev in g and (prev, node) in net.edge_cost:
                        cand = g[prev] + net.cost(prev, node)
                        if best is None or cand < best[0]:
                            best = (cand, hops.get(prev, 0) + 1)
                if best:
                    g[node], hops[node] = round(best[0], 2), best[1]
            revealed.append(node)
            frames.append({"node": node, "opened": len(revealed),
                           "cost": g.get(node, 0.0), "hops": hops.get(node, 0)})
        return frames

    # -- locks ---------------------------------------------------------
    def effective(self):
        net = self.net
        for node in sorted(self.locked):
            net = net.without(node)
        return net

    def toggle_lock(self, node):
        if node in (self.net.start, self.net.target):
            return "protected"
        if node in self.locked:
            self.locked.discard(node)
            outcome = "unlocked"
        else:
            self.locked.add(node)
            outcome = "locked"
        self.recompute()
        self.reset()            # the replay on screen no longer applies
        return outcome

    def recompute(self):
        net = self.effective()
        result = dijkstra(net)
        if result.path is None:
            self.attack = {"cost": None, "path": None, "delta": None}
        else:
            cost = result.cost(net)
            self.attack = {"cost": cost, "path": result.path,
                           "delta": round(cost - self.base, 2)}
        self.patch = patch_rows(net)[1]

    def clear_locks(self):
        self.locked.clear()
        self.recompute()

    # -- what the window shows -----------------------------------------
    def live(self):
        if not self.frames:
            return {"opened": 0, "cost": 0.0, "hops": 0, "dead": 0}
        shown = self.frames[:max(1, self.revealed)]
        dead = set(self.result.dead_end_nodes) if self.result else set()
        last = shown[-1]
        return {"opened": last["opened"], "cost": last["cost"], "hops": last["hops"],
                "dead": len([n for n in (f["node"] for f in shown) if n in dead])}

    def counter_rows(self):
        if not self.done or not self.result:
            live = self.live()
            return [("الأجهزة المفتوحة", str(live["opened"]), INK, 0),
                    ("التكلفة الحالية", "%.2f" % live["cost"], INK, 0),
                    ("عدد الخطوات", str(live["hops"]), INK, 0),
                    ("الطرق المسدودة", str(live["dead"]), GOLD, 0),
                    ("الزمن المنقضي", "%.2fs" % self.elapsed, MUTED, 0)]
        cost = self.result.cost(self.run_net)
        hops = self.result.hops
        opened = len(self.frames) if self.frames else self.result.expanded
        return [("الأجهزة المفتوحة", str(opened), INK, 0),
                ("التكلفة الحالية", "—" if cost is None else "%.2f" % cost, INK, 0),
                ("عدد الخطوات", "—" if hops is None else str(hops), INK, 0),
                ("الطرق المسدودة", str(self.result.dead_ends), GOLD, 0),
                ("الزمن المنقضي", "%.2fs" % self.elapsed, MUTED, 0)]

    def result_rows(self):
        rows = []
        for key, (label_ar, label_en) in ALGORITHMS.items():
            res = self.reference[key]
            cost = res.cost(self.net)
            hops = res.hops
            if key == "dfs":
                value = "%s · %.1f · %s · %d paths" % (label_en, cost, hops, len(self.paths))
            else:
                value = "%s · %.1f · %s" % (label_en, cost, hops)
            rows.append((label_ar, value, INK if key != "dijkstra" else MUTED, 0))
        return rows

    def attack_rows(self):
        cost, delta = self.attack["cost"], self.attack["delta"]
        if cost is None:
            rows = [("التكلفة الأساسية", "%.1f" % self.base, INK, 0),
                    ("بعد الحجب", "غير قابل للوصول", RED, 0),
                    ("الفرق", "—", RED, 0)]
        else:
            rows = [("التكلفة الأساسية", "%.1f" % self.base, INK, 0),
                    ("بعد الحجب", "%.1f" % cost, INK, 0),
                    ("الفرق", "%+.1f" % delta, GREEN if delta > 0 else MUTED, 0)]
        path = self.attack["path"] or []
        text = " → ".join(path) if path else "—"
        rows.append(("المسار", text, MUTED, -2 if len(text) <= 40 else -3))
        if self.locked:
            names = [self.net.label(n) for n in sorted(self.locked)]
            text = " + ".join(names)
            rows.append(("المحجوب", text, GOLD, -2 if len(text) <= 40 else -3))
        return rows

    def patch_rows(self):
        rows = []
        for label, delta in self.patch[:PATCH_ROWS_SHOWN]:
            if delta is None:
                continue
            text = "∞" if delta == float("inf") else "%+.1f" % delta
            rows.append((label, text, GREEN if delta and delta > 0 else MUTED, 0))
        return rows

    def status_ar(self):
        if self.running:
            return "جارٍ التشغيل"
        return "انتهى" if self.done and self.result else "جاهز"

    def status_en(self):
        bits = []
        if self.key:
            bits.append(ALGORITHMS[self.key][1])
        bits.append("%d devices · %d edges" % (len(self.net), len(self.net.edges)))
        if self.locked:
            bits.append("%d locked" % len(self.locked))
        return "  ·  ".join(bits)



# --------------------------------------------------------------------------
# The window.
# --------------------------------------------------------------------------
CARD_SPEC = (("counters", "counter_rows", "العدادات"),
             ("results", "result_rows", "النتائج"),
             ("attack", "attack_rows", "أرخص هجوم"),
             ("patch", "patch_rows", "ترتيب التحصين"))
BACKDROP_BANDS = 40
GRID_STEP = 30


def pick_family(root):
    families = set(tkfont.families(root))
    for name in ("Segoe UI", "Tahoma", "DejaVu Sans", "Arial", "Helvetica"):
        if name in families:
            return name
    return "TkDefaultFont"


def card_head(font_ui):
    return font_ui * 2.1 + 10


def card_row(font_ui):
    return font_ui * 1.62


class Card:
    """A titled panel: accent mark, title, then value-big / label-small rows."""

    def __init__(self, parent, title, family, font_ui):
        self.frame = tk.Frame(parent, bg=PANEL, bd=0, highlightthickness=1,
                              highlightbackground=BORDER, highlightcolor=BORDER)
        self.family, self.font_ui = family, font_ui
        self.width = self.height = 0
        head = card_head(font_ui)
        holder = tk.Frame(self.frame, bg=PANEL, height=head)
        holder.pack(fill="x")
        holder.pack_propagate(False)
        tk.Frame(holder, bg=ACCENT, width=3, height=max(8, head - 18)).place(
            relx=1.0, x=-6, y=9, anchor="ne")
        tk.Label(holder, text=shape(title), bg=PANEL, fg=INK_DIM, anchor="e",
                 font=(family, -max(9, font_ui - 1), "bold")).pack(
            fill="both", expand=True, padx=(10, 16), pady=(6, 2))
        tk.Frame(self.frame, bg=BORDER_SOFT, height=1).pack(fill="x", padx=10)
        self.body = tk.Frame(self.frame, bg=PANEL)
        self.body.pack(fill="both", expand=True, padx=12, pady=(1, 1))
        self.rows = []
        self._signature = None
        self._fonts = {}

    def measure(self, text, size, bold=False):
        key = (int(size), bool(bold))
        if key not in self._fonts:
            self._fonts[key] = tkfont.Font(family=self.family, size=-abs(int(size)),
                                           weight="bold" if bold else "normal")
        return self._fonts[key].measure(text)

    def value_size(self, label, value, delta):
        """Largest value size that still leaves the label its own room."""
        base = self.font_ui + delta + 2
        label_w = self.measure(shape(label), max(9, self.font_ui - 2))
        avail = max(70, self.width - 24 - label_w - 10)
        size = base
        while size > 8 and self.measure(value, size, True) > avail:
            size -= 1
        return size

    def capacity(self):
        if self.height <= 1:
            return max(1, len(self.rows))
        return max(1, int((self.height - card_head(self.font_ui) - 3) // card_row(self.font_ui)))

    def update(self, rows):
        signature = tuple(r[3] for r in rows)
        if signature != self._signature:
            for row in self.rows:
                row[0].destroy()
            self.rows = []
            for _label, _value, _colour, delta in rows:
                row = tk.Frame(self.body, bg=PANEL, height=card_row(self.font_ui))
                row.pack_propagate(False)
                value = tk.Label(row, text="", bg=PANEL, fg=INK, anchor="w",
                                 font=(self.family, -(self.font_ui + delta + 2), "bold"))
                label = tk.Label(row, text="", bg=PANEL, fg=MUTED, anchor="e",
                                 font=(self.family, -max(9, self.font_ui - 2)))
                value.pack(side="left", padx=(0, 6))
                label.pack(side="right", padx=(6, 0))
                row.pack(fill="x")
                self.rows.append((row, label, value))
            self._signature = signature
        shown = min(len(rows), self.capacity())
        for index in range(shown, len(self.rows)):
            self.rows[index][0].pack_forget()
        for index, (label_text, value_text, colour, delta) in enumerate(rows):
            if index >= shown:
                break
            row, label, value = self.rows[index]
            value.configure(text=value_text, fg=colour,
                            font=(self.family, -self.value_size(label_text, value_text, delta),
                                  "bold"))
            label.configure(text=shape(label_text), fg=MUTED)


class App:
    def __init__(self, net, size=None, start_algorithm=None):
        self.net = net
        self.analyzer = Analyzer(net)
        self.root = tk.Tk()
        self.family = pick_family(self.root)
        self.root.configure(bg=BG)
        self.root.title("AttackPath Analyzer  |  محلل مسارات الهجوم")
        self.notice = ""
        self.pending = None
        self.animation = None
        self.hover = None
        self._fonts = {}

        width, height = size or self._default_size()
        self.root.geometry("%dx%d" % (width, height))
        self.root.minsize(1040, 660)

        self.canvas = tk.Canvas(self.root, bg=CANVAS_BOTTOM, highlightthickness=0, bd=0)
        self.panel = tk.Frame(self.root, bg=BG, bd=0, highlightthickness=0)

        self.status_rule = tk.Frame(self.root, bg=BORDER_SOFT, bd=0, height=1)
        self.status = tk.Frame(self.root, bg=STATUS, bd=0, highlightthickness=0)
        self.dot = tk.Label(self.status, text="\u25cf", bg=STATUS, fg=MUTED,
                            font=(self.family, -9))
        self.status_left = tk.Label(self.status, text="", bg=STATUS, fg=MUTED,
                                    font=(self.family, -11), anchor="w")
        self.status_right = tk.Label(self.status, text="", bg=STATUS, fg=MUTED,
                                     font=(self.family, -11), anchor="e")
        self.dot.pack(side="left", padx=(12, 7))
        self.status_left.pack(side="left", padx=(0, 12))
        self.status_right.pack(side="right", padx=12)

        self.toolbar = tk.Frame(self.root, bg=TOOLBAR, bd=0, highlightthickness=0)
        self.toolbar_rule = tk.Frame(self.toolbar, bg=BORDER, bd=0, height=1)
        self.toolbar_accent = tk.Frame(self.toolbar, bg=ACCENT, bd=0, height=2)
        self.title = tk.Label(self.toolbar, text=shape("محلل مسارات الهجوم"), bg=TOOLBAR,
                              fg=INK, font=(self.family, -22, "bold"), anchor="e")
        self.buttons = {}
        for key in BUTTONS + ["reset"]:
            label_ar = ALGORITHMS[key][0] if key in ALGORITHMS else "إعادة ضبط"
            label_en = ALGORITHMS[key][1] if key in ALGORITHMS else "Reset"
            button = tk.Button(self.toolbar, text="%s\n%s" % (shape(label_ar), label_en),
                               font=(self.family, -12), justify="center", relief="flat",
                               bd=0, highlightthickness=0, padx=0, pady=0, takefocus=0,
                               bg=PANEL_RAISED, fg=INK_DIM, activebackground=ACCENT,
                               activeforeground=ON_ACCENT, cursor="hand2",
                               command=lambda k=key: self.on_button(k))
            button.bind("<Enter>", lambda _e, k=key: self.set_hover(k, True))
            button.bind("<Leave>", lambda _e, k=key: self.set_hover(k, False))
            self.buttons[key] = button

        self.cards = {}
        for name, _key, title in CARD_SPEC:
            self.cards[name] = Card(self.panel, title, self.family,
                                    metrics(width, height)["font_ui"])

        self.canvas.bind("<Button-1>", self.on_click)
        self.canvas.bind("<Motion>", self.on_motion)
        self.root.bind("<Configure>", self.on_configure)
        self.root.bind("<Escape>", lambda _e: self.on_button("reset"))
        self.root.bind("<F5>", lambda _e: self.on_button("reset"))

        self.width, self.height = width, height
        self.relayout(width, height)
        self.refresh()
        self.root.after(60, self.refresh)      # repaint once the canvas is mapped
        if start_algorithm:
            self.root.after(400, lambda: self.on_button(start_algorithm))

    # -- layout --------------------------------------------------------
    def _default_size(self):
        width = max(1040, min(1680, int(self.root.winfo_screenwidth() * 0.86)))
        height = max(660, min(980, int(self.root.winfo_screenheight() * 0.84)))
        return width, height

    def relayout(self, width, height):
        self.width, self.height = width, height
        m = metrics(width, height)
        font_ui = m["font_ui"]
        self.layout = build_layout(width, height, self.net)

        tx0, ty0, tw, th = m["toolbar"]
        self.toolbar.place(x=tx0, y=ty0, width=tw, height=th)
        self.toolbar_rule.place(x=0, y=th - 1, width=tw, height=1)
        self.toolbar_accent.place(x=tw - 116, y=th - 3, width=100, height=2)
        self.title.place(x=tw - 300, y=0, width=284, height=th)
        bx = tx0 + 14
        for key in BUTTONS + ["reset"]:
            label_ar = ALGORITHMS[key][0] if key in ALGORITHMS else "إعادة ضبط"
            label_en = ALGORITHMS[key][1] if key in ALGORITHMS else "Reset"
            bw = max(text_width(shape(label_ar), font_ui, arabic=True),
                     text_width(label_en, font_ui)) + 28
            self.buttons[key].place(x=bx, y=ty0 + 8, width=bw, height=th - 16)
            bx += bw + 8

        cx, cy, cw, ch = m["canvas"]
        self.canvas.place(x=cx, y=cy, width=cw, height=ch)

        px, py, pw, ph = m["panel"]
        self.panel.place(x=px, y=py, width=pw, height=ph)

        sx, sy, sw, sh = m["status"]
        self.status_rule.place(x=sx, y=sy - 1, width=sw, height=1)
        self.status.place(x=sx, y=sy, width=sw, height=sh)

        self.place_cards(font_ui)
        self.status_left.configure(font=(self.family, -max(9, font_ui - 1)))
        self.status_right.configure(font=(self.family, -max(9, font_ui - 1)))

    def place_cards(self, font_ui):
        """Stack the four cards, each tall enough for the rows it holds."""
        px, py, pw, ph = metrics(self.width, self.height)["panel"]
        counts = {name: len(getattr(self.analyzer, key)()) for name, key, _t in CARD_SPEC}
        gap, row, head = 6, card_row(font_ui), card_head(font_ui)

        def natural(n):
            return head + max(1, n) * row + 6

        heights = {k: natural(counts[k]) for k in ("counters", "results", "attack")}
        patch_h = ph - sum(heights.values()) - 3 * gap
        if patch_h < natural(3):
            deficit = natural(3) - patch_h
            for name in ("counters", "results", "attack"):
                take = min(deficit, heights[name] - natural(2))
                if take > 0:
                    heights[name] -= take
                    deficit -= take
            patch_h = ph - sum(heights.values()) - 3 * gap
        heights["patch"] = max(60.0, patch_h)

        y = py
        for name, _key, _title in CARD_SPEC:
            card = self.cards[name]
            card.font_ui = font_ui
            card.width, card.height = pw, heights[name]
            card.frame.place(x=0, y=y - py, width=pw, height=heights[name])
            y += heights[name] + gap

    def on_configure(self, event):
        if event.widget is not self.root:
            return
        if event.width == self.width and event.height == self.height:
            return
        if self.pending:
            self.root.after_cancel(self.pending)
        self.pending = self.root.after(120, self.apply_resize)

    def apply_resize(self):
        self.pending = None
        self.relayout(self.root.winfo_width(), self.root.winfo_height())
        self.refresh()

    # -- painting ------------------------------------------------------
    def font(self, size, bold=False):
        key = (int(size), bool(bold))
        if key not in self._fonts:
            self._fonts[key] = tkfont.Font(family=self.family, size=-abs(int(size)),
                                           weight="bold" if bold else "normal")
        return self._fonts[key]

    def paint_backdrop(self):
        """Soft vertical gradient, faint grid, hairline frame."""
        c = self.canvas
        w, h = c.winfo_width(), c.winfo_height()
        if w <= 1 or h <= 1:
            return
        band = max(1, int(round(h / BACKDROP_BANDS)))
        for y in range(0, h, band):
            c.create_rectangle(0, y, w, min(h, y + band + 1), outline="",
                               fill=blend(CANVAS_TOP, CANVAS_BOTTOM, y / max(1, h - 1)))
        for x in range(GRID_STEP, w, GRID_STEP):
            c.create_line(x, 0, x, h, fill=GRID)
        for y in range(GRID_STEP, h, GRID_STEP):
            c.create_line(0, y, w, y, fill=GRID)
        c.create_rectangle(0.5, 0.5, w - 0.5, h - 0.5, outline=BORDER_SOFT)

    def paint_scene(self):
        c = self.canvas
        lay = self.layout
        fonts = lay.fonts
        cx, cy, cw, ch = lay.metrics["canvas"]
        ox, oy = cx, cy
        state = self.analyzer
        result = state.result
        trace = [f["node"] for f in state.frames[:state.revealed]]
        done = state.done and result is not None
        path = list(result.path or []) if done else []
        dead_all = set(result.dead_end_nodes) if result else set()
        dead = dead_all if done else set(trace) & dead_all
        active = trace[-1] if (state.running and trace) else None
        alt = list(state.attack["path"] or []) if (state.locked and state.attack["path"]) else []
        locked = set(state.locked)

        # legend
        kinds, states = lay.legend
        for kind, shaped, lx, ly in kinds:
            c.create_polygon(*rounded(lx - ox, ly - oy - 7, lx - ox + 15, ly - oy + 7, 3),
                             fill=PANEL, outline=KIND_COLOUR[kind], width=1.4)
            c.create_text(lx - ox + 21, ly - oy, text=shaped, fill=INK, anchor="w",
                          font=self.font(fonts["ui"]))
        for shaped, colour, lx, ly in states:
            c.create_line(lx - ox, ly - oy, lx - ox + 17, ly - oy, fill=colour, width=3.4,
                          capstyle="round")
            c.create_text(lx - ox + 23, ly - oy, text=shaped, fill=MUTED, anchor="w",
                          font=self.font(fonts["ui"]))

        path_pairs = set(zip(path, path[1:]))
        alt_pairs = set(zip(alt, alt[1:]))

        def draw_route(route, colour, width):
            _src, _dst, points, arrow = route
            flat = [v - (ox if i % 2 == 0 else oy) for pt in points
                    for i, v in enumerate(pt)]
            c.create_line(*flat, fill=colour, width=width, capstyle="round",
                          joinstyle="round")
            flat = [v - (ox if i % 2 == 0 else oy) for pt in arrow
                    for i, v in enumerate(pt)]
            c.create_polygon(*flat, fill=colour, outline=colour)

        for route in lay.routes:
            if (route[0], route[1]) not in path_pairs | alt_pairs:
                draw_route(route, EDGE, 1.3)
        for route in lay.routes:
            if (route[0], route[1]) in alt_pairs:
                draw_route(route, GOLD, 3.4)
        for route in lay.routes:
            if (route[0], route[1]) in path_pairs:
                draw_route(route, GREEN, 4.0)

        order = {node: i + 1 for i, node in enumerate(trace)}
        node_font, small = fonts["node"], fonts["small"]
        for box in lay.boxes.values():
            fill, border, width = PANEL, blend(KIND_COLOUR[box.kind], PANEL, 0.8), 1.5
            if box.id in locked:
                fill, border = LOCKED_FILL, RED
            if box.id in dead:
                border, width = RED, 2.4
            if box.id in trace:
                border, width = ACCENT, 2.2
            if box.id in path:
                border, width = GREEN, 3.2
            if box.id == active:
                width = 4.0
                fill = blend(ACCENT, fill, 0.16)
            c.create_polygon(*rounded(box.x0 - ox, box.y0 - oy, box.x1 - ox, box.y1 - oy, 10),
                             fill=fill, outline=border, width=width, joinstyle="round")
            strip_w = max(3.0, node_font * 0.30)
            if box.id not in locked:      # the kind keeps its own hue on a left strip
                c.create_polygon(*rounded(box.x0 - ox + 3, box.y0 - oy + 5,
                                          box.x0 - ox + 3 + strip_w, box.y1 - oy - 5, 2),
                                 fill=KIND_COLOUR[box.kind], outline="")
            if box.id in locked:
                c.create_line(box.x0 - ox + 9, box.y0 - oy + 9, box.x1 - ox - 9,
                              box.y1 - oy - 9, fill=LOCKED_CROSS, width=2.6)
                c.create_line(box.x0 - ox + 9, box.y1 - oy - 9, box.x1 - ox - 9,
                              box.y0 - oy + 9, fill=LOCKED_CROSS, width=2.6)
            ink = LOCKED_TEXT if box.id in locked else INK
            line_h = node_font * 1.22
            first = box.cy - (len(box.lines) - 1) * line_h / 2
            for i, line in enumerate(box.lines):
                c.create_text(box.cx - ox, first + i * line_h - oy, text=line, fill=ink,
                              anchor="c", font=self.font(node_font))
            if box.id in dead and box.id not in locked:
                c.create_line(box.x1 - ox - 15, box.y0 - oy + 6, box.x1 - ox - 5,
                              box.y0 - oy + 16, fill=RED, width=2.2)
                c.create_line(box.x1 - ox - 15, box.y0 - oy + 16, box.x1 - ox - 5,
                              box.y0 - oy + 6, fill=RED, width=2.2)
            if box.id in order and box.id not in locked:
                r = max(6.0, small * 0.60)
                bx, by = box.x0 - ox + 5 + strip_w + r, box.y0 - oy + r + 4
                c.create_oval(bx - r, by - r, bx + r, by + r, fill=ACCENT,
                              outline=BG, width=1.2)
                c.create_text(bx, by, text=str(order[box.id]), fill=ON_ACCENT,
                              font=self.font(max(8, int(r * 1.6)), True))

    # -- refresh -------------------------------------------------------
    def refresh(self):
        state = self.analyzer
        counts = tuple(len(getattr(state, key)()) for _n, key, _t in CARD_SPEC)
        if counts != getattr(self, "_counts", None):
            self._counts = counts
            self.place_cards(metrics(self.width, self.height)["font_ui"])
        self.canvas.delete("all")
        self.paint_backdrop()
        self.paint_scene()
        for name, key, _title in CARD_SPEC:
            self.cards[name].update(getattr(state, key)())
        if self.notice:
            self.status_left.configure(text=self.notice, fg=ACCENT)
        else:
            self.status_left.configure(text=state.status_en(), fg=MUTED)
        self.status_right.configure(text=shape(state.status_ar()))
        self.dot.configure(fg=ACCENT if state.running else (GREEN if state.done else MUTED))
        self.paint_buttons()

    def set_hover(self, key, entered):
        self.hover = key if entered else (None if self.hover == key else self.hover)
        self.paint_buttons()

    def paint_buttons(self):
        active = self.analyzer.key if self.analyzer.running else None
        for key, button in self.buttons.items():
            if key == active:
                button.configure(bg=ACCENT, fg=ON_ACCENT,
                                 activebackground=blend("#FFFFFF", ACCENT, 0.2),
                                 activeforeground=ON_ACCENT)
            elif key == self.hover:
                button.configure(bg=blend(ACCENT, PANEL_RAISED, 0.22), fg=INK,
                                 activebackground=blend(ACCENT, PANEL_RAISED, 0.35),
                                 activeforeground=INK)
            else:
                button.configure(bg=PANEL_RAISED, fg=INK_DIM,
                                 activebackground=blend(ACCENT, PANEL_RAISED, 0.35),
                                 activeforeground=INK)

    # -- interaction ---------------------------------------------------
    def on_button(self, key):
        self.notice = ""
        self.stop_animation()
        if key == "reset":
            self.analyzer.reset()
            self.analyzer.clear_locks()
            self.refresh()
            return
        self.analyzer.run(key)
        self.refresh()
        self.animation = self.root.after(FRAME_MS, self.tick)

    def tick(self):
        self.animation = None
        if not self.analyzer.running:
            self.refresh()
            return
        alive = self.analyzer.step()
        self.refresh()
        if alive:
            self.animation = self.root.after(FRAME_MS, self.tick)

    def stop_animation(self):
        if self.animation:
            self.root.after_cancel(self.animation)
            self.animation = None

    def device_at(self, x, y):
        box = self.layout.box_at(x + self.layout.metrics["canvas"][0],
                                 y + self.layout.metrics["canvas"][1])
        return box.id if box else None

    def on_click(self, event):
        device = self.device_at(event.x, event.y)
        if not device:
            return
        outcome = self.analyzer.toggle_lock(device)
        label = self.net.label(device)
        if outcome == "protected":
            self.notice = "%s is the start or the target and cannot be locked" % label
        elif outcome == "locked":
            self.notice = "Locked %s" % label
        else:
            self.notice = "Unlocked %s" % label
        self.refresh()
        self.root.after(NOTICE_MS, self.clear_notice)

    def clear_notice(self):
        self.notice = ""
        self.refresh()

    def on_motion(self, event):
        self.canvas.configure(cursor="hand2" if self.device_at(event.x, event.y) else "")

    def run(self):
        self.root.mainloop()


def main(argv=None):
    parser = argparse.ArgumentParser(description="AttackPath Analyzer")
    parser.add_argument("--size", default=None, help="window size, e.g. 1366x768")
    parser.add_argument("--algorithm", default=None,
                        choices=list(ALGORITHMS) + ["reset"])
    args = parser.parse_args(argv)

    if sys.platform == "win32":                    # crisp text on scaled displays
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    size = None
    if args.size:
        size = tuple(int(v) for v in args.size.lower().split("x"))
    App(Network(NODES, EDGES), size=size, start_algorithm=args.algorithm).run()


if __name__ == "__main__":
    main()
