"""
واجهة بسيطة للبحث: أزرار الخوارزميات + رسم الشبكة + تلوين المسار.
البحث نفسه في search.py، الملف ده للعرض بس.
"""

import tkinter as tk

from search import graph, START, TARGET, bfs, dfs, greedy, a_star, path_cost

# مكان كل جهاز على الشاشة
POS = {
    "INTERNET": (80, 300),
    "SALES":    (270, 170),
    "VPN":      (270, 430),
    "FILESRV":  (470, 170),
    "JUMP":     (470, 430),
    "DEAD":     (470, 560),
    "BACKUP":   (660, 430),
    "CORE":     (850, 300),
}

R = 32  # نصف قطر الدايرة


def draw_network(canvas):
    """يرسم كل الخطوط الأول، وبعدين الدواير فوقها."""
    for a, edges in graph.items():
        for b, cost in edges:
            x1, y1 = POS[a]
            x2, y2 = POS[b]
            canvas.create_line(x1, y1, x2, y2, fill="#999", width=2)
            canvas.create_text((x1 + x2) / 2, (y1 + y2) / 2 - 10, text=f"{cost:g}", fill="#666")

    for node, (x, y) in POS.items():
        color = "#2E7D32" if node == START else "#B71C1C" if node == TARGET else "#1565C0"
        canvas.create_oval(x - R, y - R, x + R, y + R, fill=color, outline="")
        canvas.create_text(x, y, text=node, fill="white", font=("Arial", 9, "bold"))


def show_path(canvas, path, cost, opened, name):
    """يلوّن المسار اللي الخوارزمية لقيته."""
    canvas.delete("path")
    for a, b in zip(path, path[1:]):
        x1, y1 = POS[a]
        x2, y2 = POS[b]
        canvas.create_line(x1, y1, x2, y2, fill="#FF5722", width=5, tags="path")
    result.set(f"{name}: {' -> '.join(path)}   |   التكلفة {cost}   |   فتح {opened} جهاز")


def run_bfs(canvas):
    path, opened = bfs(START, TARGET)
    show_path(canvas, path, path_cost(path), opened, "BFS")


def run_dfs(canvas):
    paths, opened = dfs(START, TARGET, max_depth=5)
    best = min(paths, key=lambda p: p[1])
    show_path(canvas, best[0], best[1], opened, f"DFS ({len(paths)} مسار، الأرخص)")


def run_greedy(canvas):
    path, opened = greedy(START, TARGET)
    show_path(canvas, path, path_cost(path), opened, "Greedy")


def run_astar(canvas):
    path, opened = a_star(START, TARGET)
    show_path(canvas, path, path_cost(path), opened, "A*")


root = tk.Tk()
root.title("البحث في الشبكة")

bar = tk.Frame(root)
bar.pack(side="top", fill="x", padx=8, pady=8)

canvas = tk.Canvas(root, width=920, height=600, bg="white")
canvas.pack()

result = tk.StringVar(value="اختار خوارزمية")
tk.Label(root, textvariable=result, anchor="e", font=("Arial", 12)).pack(fill="x", padx=10, pady=6)

for text, fn in [("BFS", run_bfs), ("DFS", run_dfs), ("Greedy", run_greedy), ("A*", run_astar)]:
    tk.Button(bar, text=text, width=10, command=lambda f=fn: f(canvas)).pack(side="left", padx=4)

draw_network(canvas)
root.mainloop()
