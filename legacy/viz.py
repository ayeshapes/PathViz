from graphviz import Digraph

def draw(hops, name="path"):
    g = Digraph(format="png")
    g.attr(rankdir="LR")
    g.node("You", shape="box")
    prev = "You"
    for h in hops:
        node = h["ip"] or f"timeout_{h['ttl']}"
        rtt = h["rtt"]
        color = "lightgray" if rtt is None else "palegreen" if rtt < 50 else "gold" if rtt < 150 else "tomato"
        label = f"{h['ip'] or '*'}\n{'timeout' if rtt is None else f'{rtt:.1f} ms'}"
        g.node(node, label, style="filled", fillcolor=color, shape="box")
        g.edge(prev, node)
        prev = node
    g.render(name, cleanup=True)   # creates path.png