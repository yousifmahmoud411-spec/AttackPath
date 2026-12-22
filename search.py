"""
البحث في الشبكة: BFS / DFS / Greedy / A*

كل خوارزمية بتشتغل على نفس الشكل:
graph = { جهاز: [(الجهاز اللي بعده, تكلفة الخط), ...] }
"""

from collections import deque
import heapq

# شبكة صغيرة للتوضيح (تقدر تبدلها بشبكتك)
graph = {
    "INTERNET": [("SALES", 4.0), ("VPN", 3.0)],
    "SALES":    [("FILESRV", 2.0)],
    "VPN":      [("JUMP", 1.5), ("DEAD", 1.0)],
    "JUMP":     [("BACKUP", 2.0)],
    "DEAD":     [],
    "FILESRV":  [("CORE", 20.0)],
    "BACKUP":   [("CORE", 3.0)],
    "CORE":     [],
}

START = "INTERNET"
TARGET = "CORE"


def h(node):
    """تقدير الباقي: أرخص خط خارج من الجهاز.
    رقم متشائم (أقل من الحقيقة دايماً) عشان A* مايضيعش الحل الأرخص."""
    edges = graph.get(node, [])
    return min((c for _, c in edges), default=0.0)


def rebuild(parent, start, target):
    """يرجع المسار من البداية للهدف من قاموس الأب."""
    path, node = [], target
    while node != start:
        path.append(node)
        node = parent[node]
    path.append(start)
    return path[::-1]


def path_cost(path):
    """تكلفة مسار كامل."""
    total = 0.0
    for a, b in zip(path, path[1:]):
        total += next(c for n, c in graph[a] if n == b)
    return total


def bfs(start, target):
    """أقل عدد قفزات، مش أرخص تكلفة. طبقة ورا طبقة."""
    queue = deque([start])
    parent = {start: None}
    opened = 0
    while queue:
        node = queue.popleft()
        opened += 1
        if node == target:
            return rebuild(parent, start, target), opened
        for nxt, _ in graph.get(node, []):
            if nxt not in parent:
                parent[nxt] = node
                queue.append(nxt)
    return None, opened


def dfs(start, target, max_depth=5):
    """يعدّ كل المسارات البسيطة لحد عمق معين. العدد نفسه نتيجة."""
    paths = []
    opened = 0

    def walk(node, path, cost):
        nonlocal opened
        opened += 1
        if node == target:
            paths.append((list(path), cost))
            return
        if len(path) - 1 >= max_depth:
            return
        for nxt, c in graph.get(node, []):
            if nxt not in path:
                path.append(nxt)
                walk(nxt, path, cost + c)
                path.pop()

    walk(start, [start], 0.0)
    return paths, opened


def greedy(start, target):
    """ياخد الخطوة اللي شكلها أرخص في اللحظة، من غير ما يحسب اللي دفعه.
    بيوصل بسرعة بس بيقع في طرق مسدودة."""
    frontier = [(h(start), start)]
    parent = {start: None}
    opened = 0
    seen = set()
    while frontier:
        _, node = heapq.heappop(frontier)
        if node in seen:
            continue
        seen.add(node)
        opened += 1
        if node == target:
            return rebuild(parent, start, target), opened
        for nxt, _ in graph.get(node, []):
            if nxt not in seen:
                parent.setdefault(nxt, node)
                heapq.heappush(frontier, (h(nxt), nxt))
    return None, opened


def a_star(start, target):
    """أرخص مسار: التكلفة اللي دفعها + تقدير الباقي."""
    frontier = [(h(start), 0.0, start)]
    best = {start: 0.0}
    parent = {start: None}
    opened = 0
    done = set()
    while frontier:
        _, g, node = heapq.heappop(frontier)
        if node in done:
            continue
        done.add(node)
        opened += 1
        if node == target:
            return rebuild(parent, start, target), opened
        for nxt, c in graph.get(node, []):
            ng = g + c
            if ng < best.get(nxt, float("inf")):
                best[nxt] = ng
                parent[nxt] = node
                heapq.heappush(frontier, (ng + h(nxt), ng, nxt))
    return None, opened


if __name__ == "__main__":
    p, o = bfs(START, TARGET)
    print("BFS     :", " -> ".join(p), "| تكلفة", path_cost(p), "| قفزات", len(p) - 1, "| فتح", o)

    paths, o = dfs(START, TARGET, max_depth=5)
    print("DFS     :", len(paths), "مسار | فتح", o)
    for path, cost in paths:
        print("           ", " -> ".join(path), "| تكلفة", cost)

    p, o = greedy(START, TARGET)
    print("Greedy  :", " -> ".join(p), "| تكلفة", path_cost(p), "| فتح", o)

    p, o = a_star(START, TARGET)
    print("A*      :", " -> ".join(p), "| تكلفة", path_cost(p), "| فتح", o)
