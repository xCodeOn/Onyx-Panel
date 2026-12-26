#!/usr/bin/env python3
"""Read-only source inventory of original Onyx 3.1.5; no imports/execution."""
import ast, hashlib, json, pathlib, subprocess, sys
source = pathlib.Path(sys.argv[1]).resolve()
out = pathlib.Path(sys.argv[2]) if len(sys.argv)>2 else pathlib.Path(__file__).with_name("baseline-manifest.json")
texts = {p.name:p.read_text() for p in sorted(source.glob("*.py"))}
trees = {k:ast.parse(v, filename=k) for k,v in texts.items()}
panel = trees["panel.py"]
handler=next(n for n in panel.body if isinstance(n,ast.ClassDef) and n.name=="Handler")
funcs={n.name:n for n in handler.body if isinstance(n,ast.FunctionDef)}

def literal(n):
    if isinstance(n,ast.Constant) and isinstance(n.value,str):return n.value
    if isinstance(n,ast.Name):
        return {"PANEL_PATH":"{panel}","SUB_PREFIX":"/onyx-sub/"}.get(n.id)
    if isinstance(n,ast.Attribute) and ast.unparse(n)=="node_api.API_PREFIX":return "/onyx-api/v1"
    if isinstance(n,ast.BinOp) and isinstance(n.op,ast.Add):
        l,r=literal(n.left),literal(n.right)
        if l is not None and r is not None:return l+r
    return None

def exacts(test):
    if isinstance(test,ast.BoolOp) and isinstance(test.op,ast.Or):
        return [v for a in test.values for v in exacts(a)]
    if isinstance(test,ast.Compare) and isinstance(test.left,ast.Name) and test.left.id=="path" and len(test.ops)==1:
        if isinstance(test.ops[0],ast.Eq):
            v=literal(test.comparators[0]); return [v] if v is not None else []
        if isinstance(test.ops[0],ast.In) and isinstance(test.comparators[0],(ast.List,ast.Tuple)):
            return [x for n in test.comparators[0].elts if (x:=literal(n)) is not None]
    return []

def action_values(n):
    # Extract actual positive and negative checks for form operation/kind selectors.
    for q in ast.walk(n):
        if not isinstance(q,ast.If):continue
        for cmp in ast.walk(q.test):
            if not isinstance(cmp,ast.Compare) or not isinstance(cmp.left,ast.Name):continue
            if cmp.left.id not in {"operation","action","kind","op","provider","mode","target"}:continue
            if len(cmp.ops)!=1:continue
            v=cmp.comparators[0]
            vals=[x.value for x in v.elts if isinstance(x,ast.Constant) and isinstance(x.value,str)] if isinstance(v,(ast.List,ast.Tuple)) else [v.value] if isinstance(v,ast.Constant) and isinstance(v.value,str) else []
            if not vals:continue
            yield {"selector":cmp.left.id,"comparison":type(cmp.ops[0]).__name__,"values":vals,"line":q.lineno}

def source_calls(n):
    calls={ast.unparse(c.func) for c in ast.walk(n) if isinstance(c,ast.Call)}
    return sorted(c for c in calls if c.startswith(("self.send_","self.redirect","ctl","web_updates.","components.","routing_api.","cascade_api.","node_api.","onyx_","server_metrics.","openflux.","telegram_api.")))

observer=ast.literal_eval(next(n.value for n in trees['onyx_access.py'].body if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id=="OBSERVER_PAGES" for x in n.targets)))
records={}
def add(method,path,node,guard,kind="exact"):
    # First dispatch branch establishes auth scope; nested path checks do not redefine it.
    key=method+" "+path
    if key in records:return
    suffix=path.removeprefix("{panel}")
    records[key]={"method":method,"path":path,"kind":kind,"guard":guard,"observer_allowed":guard=="session" and suffix in observer if method=="GET" else guard=="session_admin_csrf" and suffix=="/logout",
        "source":"panel.py","line":node.lineno,"end_line":node.end_lineno,"predicate":ast.unparse(node.test),"operations":list(action_values(node)),"calls":source_calls(node),"migration_status":"UNVERIFIED"}

# All statically exact route branches incl. grouped aliases.
for method,name in [("GET","do_GET"),("POST","do_POST")]:
    f=funcs[name]
    for n in sorted(ast.walk(f),key=lambda x:getattr(x,"lineno",0)):
        if not isinstance(n,ast.If):continue
        for p in exacts(n.test):
            if p.startswith("/onyx-api/v1/"):guard="node_bearer"
            elif method=="GET":
                if p=="{panel}/gdrive-callback":guard="session_oauth_state_no_explicit_role_check"
                elif n.lineno<1590:guard="public"
                else:guard="session"
            elif p=="{panel}/login":guard="public_login_rate_limit"
            else:guard="session_admin_csrf"
            add(method,p,n,guard)

# Explicit pattern/dynamic dispatch branches missed by static equality.
patterns=[
 ("GET","/onyx-sub/{token}","do_GET",1374,"public_token_rate_limit"),
 ("GET","{panel}/__icon/{size}","do_GET",1415,"public_validated_asset"),
 ("GET","{panel}/__font/{filename}","do_GET",1499,"public_validated_asset"),
 ("GET","{panel}/__flag/{country}.svg","do_GET",1537,"public_validated_asset"),
 ("GET","/onyx-invite/{token}","do_GET",1551,"public_token_rate_limit"),
 ("POST","/onyx-invite/{token}/claim","do_POST",2432,"public_token_rate_limit"),
 ("GET","{panel}/api/v1/ping","web_api_get",1302,"external_bearer"),
 ("GET","{panel}/api/v1/clients","web_api_get",1304,"external_bearer"),
 ("GET","{panel}/api/v1/clients/{uid}/link","web_api_get",1306,"external_bearer"),
 ("POST","{panel}/api/v1/clients","web_api_post",1313,"external_bearer"),
 ("POST","{panel}/api/v1/clients/{uid}/renew","web_api_post",1320,"external_bearer"),
 ("POST","{panel}/api/v1/clients/{uid}/toggle","web_api_post",1325,"external_bearer"),
 ("POST","{panel}/api/v1/clients/{uid}/delete","web_api_post",1329,"external_bearer"),
]
for method,p,fn,line,g in patterns:
    n=next(n for n in ast.walk(funcs[fn]) if isinstance(n,ast.If) and n.lineno==line)
    add(method,p,n,g,"pattern" if "{" in p.removeprefix("{panel}") else "exact")

worker=next(n for n in panel.body if isinstance(n,ast.FunctionDef) and n.name=="main")
workers=[]
for n in ast.walk(worker):
    if isinstance(n,ast.Call) and ast.unparse(n.func)=="threading.Thread":
        for k in n.keywords:
            if k.arg=="target":workers.append(ast.unparse(k.value))

modules=[]
for name,tree in trees.items():
    fns=[{"name":n.name,"line":n.lineno,"end_line":n.end_lineno} for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))]
    paths=[]
    for n in tree.body:
        if isinstance(n,(ast.Assign,ast.AnnAssign)):
            val=n.value
            if val is not None and any(isinstance(c,ast.Constant) and isinstance(c.value,str) and c.value.startswith(("/var/lib/onyx","/etc/onyx","/etc/tproxy","/opt/onyx","/srv/tproxy","/usr/local/sbin/onyx")) for c in ast.walk(val)):
                # Expressions only, never actual path contents.
                paths.append({"line":n.lineno,"assignment":ast.unparse(n)[:1000]})
    modules.append({"name":name,"lines":len(texts[name].splitlines()),"sha256":hashlib.sha256(texts[name].encode()).hexdigest(),"functions":fns,"legacy_paths":paths,"migration_status":"UNVERIFIED"})
backups=ast.literal_eval(next(n.value for n in panel.body if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id=="BACKUP_FILES" for x in n.targets)))
manifest={
 "baseline":{"version":(source/"VERSION").read_text().strip(),"git_commit":subprocess.check_output(["git","-C",str(source),"rev-parse","HEAD"],text=True).strip()},
 "method":"AST equality/grouped route scan + explicit dynamic route selectors; source lines and auth gates; baseline inventory NOT proof of Go parity",
 "routes":sorted(records.values(),key=lambda x:(x["method"],x["line"],x["path"])),
 "observer_get_suffixes":list(observer),"observer_post_suffixes":["/logout"],"observer_post_note":"Authorization exception only: no explicit POST logout handler, GET logout clears cookie.",
 "workers":workers,"modules":modules,"backup_files":[{"archive_entry":a,"legacy_path":p,"required":r} for a,p,r in backups],
}
out.write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+"\n")
print(f"{manifest['baseline']['version']}: {len(records)} route records, {len(workers)} workers, {len(modules)} modules")
