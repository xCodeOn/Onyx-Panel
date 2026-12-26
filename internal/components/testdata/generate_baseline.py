#!/usr/bin/env python3
"""Generate OpenFlux catalog from baseline pure function with mock release feed."""
import ast,json,re,sys
from pathlib import Path
src=Path(sys.argv[1]);tree=ast.parse((src/"onyx_components.py").read_text())
fixture={
 "fork":[{"tag_name":"v1.2.0","assets":[{"name":"openflux-linux-amd64"}]},{"tag_name":"v1.1.1","assets":[{"name":"android.apk"}]},{"tag_name":"v1.0.0","assets":[{"name":"openflux-linux-amd64"}]},{"tag_name":"nightly-ignored","assets":[{"name":"openflux-linux-amd64"}]}],
 "upstream":[{"tag_name":"v2.0.0","prerelease":False,"assets":[{"name":"openflux-linux-amd64"}]},{"tag_name":"node-v1.2.0","prerelease":False,"assets":[{"name":"openflux-linux-amd64"}]},{"tag_name":"nightly-20261004-f9d4d75","prerelease":True,"assets":[{"name":"openflux-linux-amd64"}]},{"tag_name":"nightly-20261005-ignored","prerelease":True,"assets":[{"name":"other"}]}],
}
scope={"SPECS":{"openflux":{"repo":"https://github.com/damnurmum/OpenFlux-Android.git","upstream":"https://github.com/p1neappleXpress/OpenFlux.git"}},"_OPENFLUX_ASSET":"openflux-linux-amd64","_OPENFLUX_TAG":re.compile(r"v\d+(?:\.\d+){1,3}"),"_fetch_releases":lambda repo:fixture["fork"] if repo.startswith("damnurmum") else fixture["upstream"]}
fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="_openflux_releases")
exec(compile(ast.Module(body=[fn],type_ignores=[]),"<legacy pure OpenFlux catalog>","exec"),scope)
s,u,p=scope["_openflux_releases"]()
fixture["expected"]={"suitable":s,"unsuitable":u,"prerelease":p}
fixture["version"]="3.1.5";fixture["source_commit"]="47c476d093623ec70ab6494b3dd66ceacb708399"
Path(sys.argv[2]).write_text(json.dumps(fixture,ensure_ascii=False,indent=2)+"\n")
