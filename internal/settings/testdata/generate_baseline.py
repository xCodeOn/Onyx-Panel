#!/usr/bin/env python3
"""Extract only named pure legacy handler branches, with fake IO and time.
Run: PYTHONDONTWRITEBYTECODE=1 python3 generate_baseline.py BASELINE OUT
No panel import, filesystem mutation beyond requested output, network or host calls.
"""
import ast,copy,json,sys,types
from pathlib import Path
src=Path(sys.argv[1]);sys.path.insert(0,str(src))
import onyx_promo,onyx_limits,onyx_subscriptions,onyx_telegram,onyx_audit
tree=ast.parse((src/"panel.py").read_text())
post=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=="do_POST")
now=1700000000
clock=types.SimpleNamespace(time=lambda:now)
onyx_audit.time=clock
class Lock:
 def __enter__(self):return self
 def __exit__(self,*args):return False
class Handler:
 def send_json(self,body,status=200):self.output={"body":copy.deepcopy(body),"status":status}
 def send_html(self,html,status=200):self.output={"html":str(html),"status":status}
 def redirect(self,path):self.output={"redirect":path,"status":303}
def fixture(action,initial,form):
 state=copy.deepcopy(initial);cache=copy.deepcopy(initial);h=Handler()
 def load():return copy.deepcopy(state)
 def save(d):
  state.clear();state.update(copy.deepcopy(d))
 def audit(action,target="",details="",actor="admin"):
  d=load();onyx_audit.record(d,action,target,details,actor);save(d)
 effects=[]
 telegram=types.SimpleNamespace(normalize_config=onyx_telegram.normalize_config,EVENT_KEYS=onyx_telegram.EVENT_KEYS,get_me=lambda token:effects.append("telegram_get_me"),send_message=lambda *args:effects.append("telegram_send_test"))
 scope={"form":form,"self":h,"STATE_LOCK":Lock(),"load":load,"save":save,"audit":audit,"onyx_promo":onyx_promo,"onyx_limits":onyx_limits,"onyx_subscriptions":onyx_subscriptions,"secrets":types.SimpleNamespace(token_hex=lambda n:"ab"*n),"time":clock,"esc":str,"INVITE_PROTOCOLS":("vless","hysteria"),"MAX_HTML_BYTES":2**20,"custom_presets":lambda:copy.deepcopy(state.get("presets",[])),"save_custom_presets":lambda items:state.update(presets=copy.deepcopy(items)),"telegram_api":telegram}
 for fn in ("invites_registry","validate_html"):
  fnnode=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==fn)
  exec(compile(ast.Module(body=[fnnode],type_ignores=[]),"<pure baseline helper>","exec"),scope)
 branch=next(n for n in post.body if isinstance(n,ast.If) and ast.unparse(n.test)==f"path == PANEL_PATH + '/{action}'")
 wrapper=ast.parse("def invoke(): pass").body[0];wrapper.body=branch.body
 exec(compile(ast.fix_missing_locations(ast.Module(body=[wrapper],type_ignores=[])),"<pure baseline branch>","exec"),scope)
 scope["invoke"]()
 output=copy.deepcopy(h.output)
 return {"action":action,"form":form,"initial":cache,"expected":state,"response":output,"effects":effects}
cases=[
 ("alerts-save",{"alert_marks":{"a":1},"unknown":{"a":2}},{"enabled":"1","cpu":"88,5","load":"0,1","cooldown":"100"}),
 ("alerts-save",{"alert_marks":{"a":1}},{"enabled":"0"}),
 ("alerts-save",{"alerts":{"a":1}},{"cpu":"101"}),
 ("alerts-save",{},{"ram":"invalid"}),
 ("alerts-save",{},{"cooldown":"oops"}),
 ("backups-save",{"backups":{"cloud":{"gdrive":{"enabled":True}},"last":{"ok":True}}},{"mode":"telegram","hour":"23","keep":"30"}),
 ("backups-save",{},{"mode":"off"}),
 ("backups-save",{"backups":{"hour":1}},{"mode":"bad"}),
 ("plans-save",{"unknown":"preserve"},{"operation":"create","name":" Pro ","days":"30","max_devices":"0","vless":"1","tuic":"1","limit_gb":"1000000"}),
 ("plans-save",{"plans":[{"id":"keep"},{"id":"delete"}],"trial":{"custom":10}},{"operation":"delete","id":"delete"}),
 ("plans-save",{"trial":{"preserve":True}},{"operation":"trial","enabled":"1","days":"365","max_devices":"0"}),
 ("plans-save",{},{"operation":"create","name":"x","days":"0"}),
 ("plans-save",{},{"operation":"create","name":"x","vless":"1","limit_gb":"-1"}),
 ("plans-save",{},{"operation":"create","name":"x"}),
 ("audit-clear",{"audit":[{"id":"old"}],"other":1},{}),
 ("promo-create",{"promo":{"codes":{"SAVE":{"bonus_days":10,"max_uses":20,"used":4}}}},{"code":" save ","bonus_days":"20","max_uses":"-1","expires_ts":"","note":"x"}),
 ("promo-delete",{"promo":{"codes":{"SAVE":{"bonus_days":10,"max_uses":20,"used":4}}}},{"code":"save"}),
 ("promo-create",{},{"code":"xx","bonus_days":"1"}),
 ("invite-action",{"invites":[]},{"operation":"create","name":" Test ","max_devices":"0","ttl_days":"500","max_uses":"100"}),
 ("invite-action",{"invites":[{"id":"existing","name":"test"}]},{"operation":"toggle","id":"existing"}),
 ("invite-action",{"invites":[{"id":"existing","name":"test","enabled":False}]},{"operation":"delete","id":"existing"}),
 ("invite-action",{"invites":"bad"},{"operation":"create","name":"x"}),
 ("invite-action",{},{"operation":"create","name":"x","max_devices":"21"}),
 ("custom-preset",{"presets":[]},{"operation":"create","name":"Custom","html":"<html>ok</html>"}),
 ("custom-preset",{"presets":[{"id":"custom-ab","name":"Old","description":"old","html":"<p>old</p>","custom":True}]},{"operation":"save","preset":"custom-ab","name":"New","description":"Changed","html":"<p>new</p>"}),
 ("custom-preset",{"presets":[{"id":"custom-ab","name":"Old","description":"old","html":"old"}]},{"operation":"delete","preset":"custom-ab"}),
 ("custom-preset",{},{"operation":"delete","preset":"builtin"}),
 ("custom-preset",{},{"operation":"create","name":"x","html":"  "}),
 ("telegram-save",{"telegram":{"token":"old"}},{"action":"save","token":"","quiet_enabled":"1","quiet_from":"-1","quiet_to":"99","event_expiry":"1"}),
 ("telegram-save",{},{"action":"save","token":"fake","quiet_from":"invalid","quiet_to":"12"}),
 ("telegram-save",{},{"action":"test","token":"fake","chat":"fixture","event_alerts":"1"}),
 ("telegram-save",{},{"action":"test","token":"fake"}),
]
out=[fixture(*case) for case in cases]
Path(sys.argv[2]).write_text(json.dumps({"version":"3.1.5","source_commit":"47c476d093623ec70ab6494b3dd66ceacb708399","now":now,"cases":out},ensure_ascii=False,indent=2)+"\n")
