"""Extract and execute legacy renderer with exclusively in-memory filesystem and services."""
import ast,copy,io,json,pathlib,re,sys,types
baseline=pathlib.Path(sys.argv[1])
sys.path.insert(0,str(baseline))
import onyx_bypass,builtins,onyx_cascade,onyx_routing,onyx_reality,onyx_warp
cases=[]
class FakeFile(io.StringIO):
 def __init__(self,path,mode,contents):
  super().__init__(contents);self.path=path;self.mode=mode
 def close(self):
  if 'w' in self.mode:files[self.path]=self.getvalue()
  super().close()
def fake_open(path,mode='r',**kwargs):
 return FakeFile(path,mode,files.get(path,''))
def replace(src,dest):files[dest]=files[src]
paths=dict(PROFILES='profiles',XRAY_PATH_FILE='path',XRAY_CONFIG='xray.json',REALITY_FILE='reality',WARP_FILE='warp',ROUTING_FILE='routing',CASCADES_FILE='cascade',UNBOUND_MARKER='unbound',XRAY_CERT='/etc/onyx-panel-xray/tls/domain.crt',XRAY_KEY='/etc/onyx-panel-xray/tls/domain.key',XRAY_BIN='fixture',XRAY_SERVICE='fixture',XRAY_VLESS_PORT=10000,XRAY_API='127.0.0.1:10085',HYSTERIA_PORT=8443,TUIC_PORT=9443)
p=pathlib.Path(__file__).with_name('render.json')
tree=ast.parse((baseline/'onyx-panelctl').read_text())
selected=[x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name in ('sync_profiles','sync_xray')]
baseusers=[{'id':'0011223344556677','name':'WEB','secret':'00'*16,'backend_port':2399},{'id':'1111223344556677','protocol':'web','secret':'11'*16,'backend_port':2400,'enabled':False},{'id':'2211223344556677','protocol':'mtproto','secret':'22'*16,'backend_port':3000},{'id':'3311223344556677','protocol':'vless','secret':'33112233-4455-6677-8899-aabbccddeeff'},{'id':'4411223344556677','protocol':'hysteria','secret':'44112233-4455-6677-8899-aabbccddeeff'},{'id':'5511223344556677','protocol':'tuic','secret':'55112233-4455-6677-8899-aabbccddeeff'},{'id':'6611223344556677','protocol':'vless','secret':'66112233-4455-6677-8899-aabbccddeeff','enabled':False}]
rows=[{'name':'default','secret':'33'*16,'backend':'127.0.0.1:2398','custom':{'keep':1}},{'name':'panel:old','secret':'fixture'},{'name':'manual','secret':'44'*16,'carrier_mode':'https'}]
old={'profiles':rows}
basecfg={'Path':'/vless-0123456789abcdef01234567','TLSReady':True}
cascade1={'id':'aa00112233445566','enabled':True,'mode':'users','users':['3311223344556677','4411223344556677'],'uuid':'11112233-4455-6677-8899-aabbccddeeff','address':'example.test','port':443,'network':'xhttp','security':'tls','stream':{'xhttpSettings':{'path':'/fixture'}}}
cascade2={'id':'bb00112233445566','enabled':True,'mode':'all','users':[],'uuid':'22112233-4455-6677-8899-aabbccddeeff','address':'other.example.test','port':443,'network':'tcp','security':'reality','flow':'xtls-rprx-vision','stream':{'realitySettings':{'serverName':'other.example.test','publicKey':'fixture'}}}
real=onyx_reality.validate({'enabled':True,'port':2053,'dest':'mask.example.test:443','private_key':'A'*43+'=','public_key':'B'*43+'=','short_ids':['00112233']})
def run_case(name,users,cfg,patched=False):
 global files
 files={'profiles':json.dumps(old),'path':cfg['Path']}
 route=cfg.get('Routing',{});warp=cfg.get('Warp',{});cascades=cfg.get('Cascades',[]);reality=cfg.get('Reality',{})
 balancer=onyx_cascade.xray_balancer
 if patched:
  def balancer(*args):
   result=onyx_cascade.xray_balancer(*args)
   if result:result['balancers']=result['balancer']
   return result
 ns=dict(paths,json=json,os=types.SimpleNamespace(path=types.SimpleNamespace(isfile=lambda p:cfg.get('TLSReady',False),exists=lambda p:cfg.get('Unbound',False),splitext=lambda p:(p.rsplit('.',1)[0],'.json')),chmod=lambda *a:None,chown=lambda *a:None,replace=replace,unlink=lambda p:files.pop(p,None)),re=re,grp=types.SimpleNamespace(getgrnam=lambda n:types.SimpleNamespace(gr_gid=1)),open=fake_open,run=lambda *a,**kw:types.SimpleNamespace(returncode=0),_panel_bypass=lambda:onyx_bypass.normalize(cfg.get('Bypass',{})),onyx_reality=types.SimpleNamespace(load=lambda p:reality,inbound=onyx_reality.inbound),onyx_routing=types.SimpleNamespace(load=lambda p:route,xray_additions=onyx_routing.xray_additions),onyx_warp=types.SimpleNamespace(load=lambda p:warp,xray_additions=onyx_warp.xray_additions),onyx_cascade=types.SimpleNamespace(load_cascades=lambda p:cascades,xray_additions=onyx_cascade.xray_additions,xray_balancer=balancer))
 exec(compile(ast.Module(body=selected,type_ignores=[]),'<mocked renderer>','exec'),ns)
 row={'name':name,'users':users,'config':cfg,'previous':old}
 ns['sync_profiles']({'users':users});row['relay']=json.loads(files['profiles'])
 try:
  ns['sync_xray']({'users':users});row['xray']=json.loads(files['xray.json'])
 except (RuntimeError,KeyError) as e:
  row['error']=str(e)
 cases.append(row)
run_case('empty',[],basecfg)
run_case('mixed',baseusers,basecfg)
run_case('TLS unavailable',baseusers,dict(basecfg,TLSReady=False))
run_case('TUIC TLS unavailable',[baseusers[5]],dict(basecfg,TLSReady=False))
run_case('bad path',[],dict(basecfg,Path='/invalid'))
run_case('IPv6 Reality hops',baseusers,dict(basecfg,Reality=real,Bypass={'ipv6':True,'hopping_ports':[3001,3002]},Unbound=True))
run_case('routing+warp+cascade',baseusers,dict(basecfg,Routing={'block_torrents':True,'direct_ips':['geoip:private'],'direct_domains':['example.org'],'ipv4_domains':['domain:example.net']},Warp={'private_key':'A'*43+'=','users':['3311223344556677','5511223344556677'],'reserved':[1,2,3]},Cascades=[cascade1,cascade2]))
run_case('legacy leastPing bug',baseusers,dict(basecfg,Bypass={'least_ping':True},Cascades=[cascade1,cascade2]))
run_case('fixed leastPing',baseusers,dict(basecfg,Bypass={'least_ping':True},Cascades=[cascade1,cascade2]),patched=True)
p.write_text(json.dumps(cases,ensure_ascii=False,indent=2)+'\n')
