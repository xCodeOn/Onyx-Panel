#!/usr/bin/env python3
"""Extract pure legacy landing helpers into an isolated scope; no panel import."""
import ast,hashlib,json,re,sys
from pathlib import Path
src=Path(sys.argv[1]);tree=ast.parse((src/"panel.py").read_text())
scope={"hashlib":hashlib,"re":re}
for name in ("insert_into_head","externalize_inline_assets"):
    fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name)
    exec(compile(ast.Module(body=[fn],type_ignores=[]),"<legacy pure landing helper>","exec"),scope)
extra=ast.parse((src/"onyx_panel_extras.py").read_text())
fn=next(n for n in extra.body if isinstance(n,ast.FunctionDef) and n.name=="preview_document")
exec(compile(ast.Module(body=[fn],type_ignores=[]),"<legacy pure preview helper>","exec"),scope)
assignment=next(n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="STANDARD_STUB" for t in n.targets))
standard=ast.literal_eval(assignment.value)
cases=[
 ("standard",standard),
 ("simple","<!doctype html><html><head><style>body{color:red}</style><style>h1{color:blue}</style></head><body style='margin:0'><h1>Hi</h1><script>window.started=1</script><script>window.ready=2</script></body></html>"),
 ("data scripts",'''<script type="application/ld+json">{"@context":"https://schema.org","name":"Onyx"}</script><script type='importmap'>{"imports":{}}</script><script type="module">console.log("hi")</script><script src="/other.js"></script>'''),
 ("inline only","<!doctype html><html><body><p style='color:green'>X</p></body></html>"),
 ("fragment","<p style=\"font-size:12px\">x</p>"),
 ("stale",'''<link rel="stylesheet" href="/panel-site-aaaaaaaaaaaa.css"> <script src='/panel-site-bbbbbbbbbbbb.js'></script> <p>text</p>'''),
 ("empty blocks","<style> </style><script> </script><p style=' '>x</p>"),
 ("case insensitive","<!DOCTYPE html><HTML><HEAD><STYLE MEDIA='all'>p{color:red}</STYLE></HEAD><BODY><SCRIPT TYPE='text/javascript'>window.x=1</SCRIPT></BODY></HTML>")
]
out={"version":"3.1.5","source_commit":"47c476d093623ec70ab6494b3dd66ceacb708399","standard_sha256":hashlib.sha256(standard.encode()).hexdigest(),"cases":[]}
for name,source in cases:
    html,css,js,css_name,js_name=scope["externalize_inline_assets"](source)
    out["cases"].append({"name":name,"source":source,"expected":{"html":html,"css":css,"js":js,"css_name":css_name,"js_name":js_name,"exists":True},"preview":scope["preview_document"](source,scope["externalize_inline_assets"])})
Path(sys.argv[2]).write_text(json.dumps(out,ensure_ascii=False,indent=2)+"\n")
