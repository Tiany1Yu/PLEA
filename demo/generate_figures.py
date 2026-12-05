#!/usr/bin/env python3
"""Create four editable RePlanGuard diagrams and matching, text-native SVGs.

The same scene primitives are written to both SVG and diagrams.net XML.  All
labels remain live text; no raster art, embedded screenshots or foreignObjects.
"""
from __future__ import annotations
from pathlib import Path
from xml.etree import ElementTree as ET
from html import escape
from base64 import b64encode
from urllib.parse import quote
import zlib
import re

if __package__:
    from .home_illustration import home_scene
    from .case_illustrations import telescope_scene, handoff_scene, rescue_scene
else:
    from home_illustration import home_scene
    from case_illustrations import telescope_scene, handoff_scene, rescue_scene

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "demo" / "site"
ASSETS = SITE / "assets"

def css_color(token):
    css = (SITE / "assets" / "cloth.css").read_text(encoding="utf-8")
    match = re.search(r"^\s*" + re.escape(token) + r"\s*:\s*(#[0-9a-fA-F]{6})\s*;", css, re.M)
    if not match:
        raise RuntimeError(f"Missing color token {token} in assets/cloth.css")
    return match.group(1)

INK = css_color("--text-primary")
FONT_SANS = "Noto Sans"

class Scene:
    def __init__(self, page_id, name, width, height):
        self.page_id, self.name, self.width, self.height = page_id, name, width, height
        self.items = []
        self._n = 0

    def _id(self, kind):
        self._n += 1
        return f"{self.page_id}-{self._n:03d}-{kind}"

    def rect(self, x, y, w, h, fill="none", stroke="none", sw=1, rx=0, dash=None):
        self.items.append(dict(type="rect", id=self._id("rect"), x=x, y=y, w=w, h=h,
                               fill=fill, stroke=stroke, sw=sw, rx=rx, dash=dash))

    def circle(self, cx, cy, r, fill="none", stroke="none", sw=1):
        self.items.append(dict(type="circle", id=self._id("circle"), cx=cx, cy=cy, r=r,
                               fill=fill, stroke=stroke, sw=sw))

    def line(self, x1, y1, x2, y2, color=INK, sw=1.5, dash=None, arrow=False):
        self.items.append(dict(type="line", id=self._id("line"), x1=x1, y1=y1, x2=x2, y2=y2,
                               color=color, sw=sw, dash=dash, arrow=arrow))

    def polyline(self, points, color=INK, sw=1.5, dash=None, arrow=False):
        for i in range(len(points)-1):
            self.line(points[i][0], points[i][1], points[i+1][0], points[i+1][1],
                      color, sw, dash, arrow and i == len(points)-2)

    def path(self, d, fill="none", stroke="none", sw=1):
        self.items.append(dict(type="path", id=self._id("path"), d=d,
                               fill=fill, stroke=stroke, sw=sw))

    def text(self, x, y, value, size=16, color=INK, family=FONT_SANS, weight=400,
             anchor="start", letter=0, italic=False):
        self.items.append(dict(type="text", id=self._id("text"), x=x, y=y, value=value,
                               size=size, color=color, family=family, weight=weight,
                               anchor=anchor, letter=letter, italic=italic))

    def svg(self):
        W, H = self.width, self.height
        out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img">']
        out.append(f'<title>{escape(self.name)}</title>')
        colors = sorted({it["color"] for it in self.items if it["type"] == "line" and it["arrow"]})
        markers = {color: f"arrow-{n}" for n, color in enumerate(colors)}
        if markers:
            out.append('<defs>')
            for color, name in markers.items():
                out.append(f'<marker id="{name}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M 0 0 L 10 5 L 0 10 z" fill="{color}"/></marker>')
            out.append('</defs>')
        for it in self.items:
            t = it["type"]
            if t == "path":
                out.append(f'<path d="{it["d"]}" fill="{it["fill"]}" stroke="{it["stroke"]}" stroke-width="{it["sw"]}"/>')
            elif t == "rect":
                dash = f' stroke-dasharray="{it["dash"]}"' if it["dash"] else ""
                out.append(f'<rect x="{it["x"]}" y="{it["y"]}" width="{it["w"]}" height="{it["h"]}" rx="{it["rx"]}" fill="{it["fill"]}" stroke="{it["stroke"]}" stroke-width="{it["sw"]}"{dash}/>')
            elif t == "circle":
                out.append(f'<circle cx="{it["cx"]}" cy="{it["cy"]}" r="{it["r"]}" fill="{it["fill"]}" stroke="{it["stroke"]}" stroke-width="{it["sw"]}"/>')
            elif t == "line":
                dash = f' stroke-dasharray="{it["dash"]}"' if it["dash"] else ""
                marker = ""
                if it["arrow"]:
                    marker = f' marker-end="url(#{markers[it["color"]]})"'
                out.append(f'<line x1="{it["x1"]}" y1="{it["y1"]}" x2="{it["x2"]}" y2="{it["y2"]}" stroke="{it["color"]}" stroke-width="{it["sw"]}" stroke-linecap="round"{dash}{marker}/>')
            elif t == "text":
                value = it["value"].split("\n")
                anchor = {"start":"start","middle":"middle","end":"end"}[it["anchor"]]
                italic = ' font-style="italic"' if it["italic"] else ""
                out.append(f'<text x="{it["x"]}" y="{it["y"]}" fill="{it["color"]}" font-family="{it["family"]}, Arial, sans-serif" font-size="{it["size"]}" font-weight="{it["weight"]}" text-anchor="{anchor}" letter-spacing="{it["letter"]}"{italic}>')
                for j, line in enumerate(value):
                    dy = "" if j == 0 else f' dy="{it["size"]*1.25}"'
                    out.append(f'<tspan x="{it["x"]}"{dy}>{escape(line)}</tspan>')
                out.append('</text>')
        out.append('</svg>')
        return "\n".join(out) + "\n"

    def drawio(self):
        model = ET.Element("mxGraphModel", {
            "dx":str(self.width), "dy":str(self.height), "grid":"0", "guides":"1",
            "tooltips":"1", "connect":"1", "arrows":"1", "fold":"1", "page":"1",
            "pageScale":"1", "pageWidth":str(self.width), "pageHeight":str(self.height),
            "math":"0", "shadow":"0"
        })
        root = ET.SubElement(model, "root")
        ET.SubElement(root, "mxCell", {"id":"0"})
        ET.SubElement(root, "mxCell", {"id":"1", "parent":"0"})
        for it in self.items:
            t = it["type"]
            if t == "path":
                add_stencil_path(root, it)
            elif t == "rect":
                st = f"rounded=0;whiteSpace=wrap;html=1;fillColor={it['fill']};strokeColor={it['stroke']};strokeWidth={it['sw']};"
                if it["rx"]: st = f"rounded=1;arcSize=8;whiteSpace=wrap;html=1;fillColor={it['fill']};strokeColor={it['stroke']};strokeWidth={it['sw']};"
                if it["dash"]: st += f"dashed=1;dashPattern={it['dash']};"
                c = ET.SubElement(root, "mxCell", {"id":it["id"],"value":"","style":st,"vertex":"1","parent":"1"})
                ET.SubElement(c,"mxGeometry",{"x":str(it["x"]),"y":str(it["y"]),"width":str(it["w"]),"height":str(it["h"]),"as":"geometry"})
            elif t == "circle":
                st = f"shape=ellipse;whiteSpace=wrap;html=1;fillColor={it['fill']};strokeColor={it['stroke']};strokeWidth={it['sw']};"
                c = ET.SubElement(root,"mxCell",{"id":it["id"],"value":"","style":st,"vertex":"1","parent":"1"})
                ET.SubElement(c,"mxGeometry",{"x":str(it["cx"]-it["r"]),"y":str(it["cy"]-it["r"]),"width":str(it["r"]*2),"height":str(it["r"]*2),"as":"geometry"})
            elif t == "line":
                st = f"edgeStyle=none;html=1;strokeColor={it['color']};strokeWidth={it['sw']};startArrow=none;endArrow={'block' if it['arrow'] else 'none'};endFill=1;"
                if it["dash"]: st += f"dashed=1;dashPattern={it['dash']};"
                c = ET.SubElement(root,"mxCell",{"id":it["id"],"value":"","style":st,"edge":"1","parent":"1"})
                g = ET.SubElement(c,"mxGeometry",{"relative":"1","as":"geometry"})
                ET.SubElement(g,"mxPoint",{"x":str(it["x1"]),"y":str(it["y1"]),"as":"sourcePoint"})
                ET.SubElement(g,"mxPoint",{"x":str(it["x2"]),"y":str(it["y2"]),"as":"targetPoint"})
            elif t == "text":
                val = "<br>".join(escape(x) for x in it["value"].split("\n"))
                style_bits = (1 if it['weight'] >= 600 else 0) + (2 if it['italic'] else 0)
                align = {'start':'left','middle':'center','end':'right'}[it['anchor']]
                st = f"text;html=1;strokeColor=none;fillColor=none;align={align};verticalAlign=top;whiteSpace=nowrap;fontFamily={it['family']};fontSize={it['size']};fontColor={it['color']};fontStyle={style_bits};spacing=0;"
                width = max(40, len(max(it["value"].split("\n"), key=len))*it["size"]*.72)
                height = it["size"]*1.5*len(it["value"].split("\n"))
                x = it["x"] if it["anchor"]=="start" else it["x"]-width/2 if it["anchor"]=="middle" else it["x"]-width
                c = ET.SubElement(root,"mxCell",{"id":it["id"],"value":val,"style":st,"vertex":"1","parent":"1"})
                ET.SubElement(c,"mxGeometry",{"x":str(x),"y":str(it["y"]-it["size"]*.94),"width":str(width),"height":str(height),"as":"geometry"})
        return model

def add_stencil_path(root, item):
    """Store one outline as a movable, recolourable diagrams.net custom shape."""
    commands = {"M": ("move", 1), "L": ("line", 1), "Q": ("quad", 2),
                "C": ("curve", 3), "Z": ("close", 0)}
    tokens = iter(item["d"].replace(",", " ").split())
    parts = []
    points = []
    for command in tokens:
        tag, count = commands[command]
        coords = [(float(next(tokens)), float(next(tokens))) for _ in range(count)]
        parts.append((tag, coords))
        points.extend(coords)
    xs, ys = zip(*points)
    left, top = min(xs), min(ys)
    width, height = max(1, max(xs)-left), max(1, max(ys)-top)
    shape = ET.Element("shape", name=item["id"], w=f"{width:g}", h=f"{height:g}",
                       aspect="variable", strokewidth="inherit")
    foreground = ET.SubElement(shape, "foreground")
    path = ET.SubElement(foreground, "path")
    for tag, coords in parts:
        attrs = {}
        for i, (x, y) in enumerate(coords, start=1):
            suffix = str(i) if len(coords) > 1 else ""
            attrs["x"+suffix] = f"{x-left:g}"
            attrs["y"+suffix] = f"{y-top:g}"
        ET.SubElement(path, tag, attrs)
    paint = ("fill" if item["fill"] != "none" else "") + ("stroke" if item["stroke"] != "none" else "")
    ET.SubElement(foreground, paint)
    xml = quote(ET.tostring(shape, encoding="unicode"), safe="").encode("ascii")
    compressor = zlib.compressobj(wbits=-15)
    encoded = b64encode(compressor.compress(xml) + compressor.flush()).decode("ascii")
    style = (f"shape=stencil({encoded});fillColor={item['fill']};"
             f"strokeColor={item['stroke']};strokeWidth={item['sw']};")
    cell = ET.SubElement(root, "mxCell", id=item["id"], style=style, vertex="1", parent="1")
    ET.SubElement(cell, "mxGeometry", {"x":f"{left:g}", "y":f"{top:g}", "width":f"{width:g}",
                                      "height":f"{height:g}", "as":"geometry"})

def main():
    ASSETS.mkdir(parents=True,exist_ok=True)
    scenes=[home_scene(Scene),telescope_scene(Scene),handoff_scene(Scene),rescue_scene(Scene)]
    files={"home":"home-figure.svg","telescope":"poster-telescope.svg","handoff":"poster-handoff.svg","rescue":"poster-rescue.svg"}
    for scene in scenes:
        target=ASSETS/files[scene.page_id]
        target.write_text(scene.svg(),encoding="utf-8",newline="\n")
        print("SVG",target.name,target.stat().st_size)
    mx=ET.Element("mxfile",{"host":"app.diagrams.net","agent":"RePlanGuard figure source","version":"24.7.17","type":"device"})
    for scene in scenes:
        d=ET.SubElement(mx,"diagram",{"id":scene.page_id,"name":scene.name})
        d.append(scene.drawio())
    ET.indent(mx,space="  ")
    drawio=ASSETS/"RePlanGuard-illustrations.drawio"
    drawio.write_bytes(ET.tostring(mx, encoding="utf-8", xml_declaration=True) + b"\n")
    print("DRAWIO",drawio.name,drawio.stat().st_size,"pages",len(scenes))

if __name__=="__main__":
    main()
