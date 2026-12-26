"""Golden artifact bytes and apply decisions; all file and command actions mocked."""
import ast,copy,io,json,pathlib,re,sys,types
base=pathlib.Path(sys.argv[1]);sys.path.insert(0,str(base))
import onyx_awg,onyx_bypass,onyx_reality
here=pathlib.Path(__file__).parent
files={}
class FakeFile(io.StringIO):
 def __init__(self,path,mode,contents):
  super().__init__(contents);self.path,self.mode=path,mode
 def close(self):
  if 'w' in self.mode:files[self.path]=self.getvalue()
  super().close()
def fake_open(path,mode='r',**kw):return FakeFile(path,mode,files.get(path,''))
def replace(src,dest):files[dest]=files[src]
calls=[];firewall={}
def run(*a,**kw):
 calls.append(list(a))
 return types.SimpleNamespace(returncode=0,stdout='default via 192.0.2.1 dev eth0',stderr='')
def reconcile(**kw):
 global firewall
 firewall=dict(TCP=sorted(kw['tcp']),UDP=sorted(kw['udp']),Routes=[dict(Input=a,Output=b) for a,b in sorted(kw['routes'])])
paths=dict(UNIT_DIR='/etc/systemd/system',MT_BIN='/opt/MTProxy/objs/bin/mtproto-proxy',MT_AES='/etc/mtproxy/proxy-secret',MT_CONF='/etc/mtproxy/proxy-multi.conf',FIREWALL_SCRIPT='/usr/local/sbin/onyx-panel-user-firewall',HYSTERIA_PORT=8443,TUIC_PORT=9443,REALITY_FILE='fixture',PROFILES='profiles',XRAY_CONFIG='xray',CADDYFILE='caddy')
tree=ast.parse((base/'onyx-panelctl').read_text())
selected=[x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name in ('normalize_proxy_secret','mtproto_secrets','write_unit','sync_firewall','remove_old_units','apply')]
web={'id':'0011223344556677','name':'WEB','secret':'00'*16,'backend_port':2399,'stats_port':8889}
mt={'id':'1111223344556677','name':'MT','protocol':'mtproto','secret':'11'*16,'device_secrets':['dd'+'11'*16,'22'*16,'22'*16,'bad'],'backend_port':3000,'stats_port':8890}
vl={'id':'2211223344556677','protocol':'vless','secret':'22112233-4455-6677-8899-aabbccddeeff'}
hy={'id':'3311223344556677','protocol':'hysteria','secret':'33112233-4455-6677-8899-aabbccddeeff'}
tu={'id':'4411223344556677','protocol':'tuic','secret':'44112233-4455-6677-8899-aabbccddeeff'}
awg=json.loads((here/'awg.json').read_text())[0]['user']
real=onyx_reality.validate({'enabled':True,'port':2053,'dest':'mask.example.test:443','private_key':'A'*43+'=','public_key':'B'*43+'=','short_ids':['00112233']})
state=dict(Restart=True,ExternalInterface='eth0',Bypass={'hopping_ports':[3001,3002]},Reality=real)
def case(name,old,new):
 global files,calls
 files={'profiles':'{}','caddy':'','xray':'{}'}
 calls=[]
 oldunits=['onyx-user-'+u['id']+'.service' for u in old if u.get('protocol','web') in ('web','mtproto') and u.get('enabled',True)]
 spy=lambda label:lambda *a,**kw:calls.append([label])
 ns=dict(paths,os=types.SimpleNamespace(path=types.SimpleNamespace(join=lambda a,b:a+'/'+b,exists=lambda p:p in files),chmod=lambda *a:None,replace=replace,listdir=lambda p:oldunits,remove=lambda p:files.pop(p,None)),re=re,copy=copy,json=json,open=fake_open,run=run,collect_traffic=lambda *a:None,_panel_bypass=lambda:onyx_bypass.normalize(state['Bypass']),onyx_awg=types.SimpleNamespace(PROTOCOLS=onyx_awg.PROTOCOLS,sync=spy('sync-awg')),onyx_reality=types.SimpleNamespace(load=lambda p:real,inbound=onyx_reality.inbound),onyx_firewall=types.SimpleNamespace(reconcile=reconcile),sync_profiles=spy('sync-relay'),sync_xray=spy('sync-xray'),adblock_reapply=spy('adblock'))
 exec(compile(ast.Module(body=selected,type_ignores=[]),'<mocked deploy>','exec'),ns)
 ns['apply']({'users':new},True,{'users':old})
 units={k:v for k,v in files.items() if k.startswith('/etc/systemd/system/') and k.endswith('.service')}
 firewall['Script']=files[paths['FIREWALL_SCRIPT']]
 return dict(Name=name,Old=old,New=new,State=state,Units=units,Firewall=firewall.copy(),Calls=calls)
cases=[case('add MTProto',[web],[web,mt]),case('add Xray',[web,mt],[web,mt,vl,hy,tu]),case('delete WEB',[web,mt],[mt]),case('add AWG',[web,vl],[web,vl,awg]),case('metadata rename',[web],[dict(web,name='New')]),case('enable MTProto',[dict(mt,enabled=False)],[mt])]
meta=json.dumps({'interface':awg['awg_interface'],'address':awg['server_address'],'mtu':onyx_awg._mtu(awg)},sort_keys=True)+'\n'
(here/'deploy.json').write_text(json.dumps({'cases':cases,'awg':{'user':awg,'config':onyx_awg._server_config(awg),'meta':meta}},ensure_ascii=False,indent=2)+'\n')
