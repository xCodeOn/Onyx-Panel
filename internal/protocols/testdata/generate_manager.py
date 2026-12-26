"""Golden manager transitions through pure AST extraction; all I/O stubbed."""
import ast,copy,io,json,pathlib,re,sys,types,uuid
src=pathlib.Path(sys.argv[1])/'onyx-panelctl'
out=pathlib.Path(__file__).with_name('manager.json')
tree=ast.parse(src.read_text())
state={'users':[{'id':'legacy','name':'Legacy','backend_port':2399,'stats_port':8889,'secret':'00'*16},{'id':'old-vless','protocol':'vless','backend_port':11111,'transport':'legacy','name':'VLESS','secret':'fixture'},{'id':'old-mieru','protocol':'mieru'},{'id':'subweb','protocol':'web','subscription_id':'id'},{'id':'sub-vless','protocol':'vless','subscription_id':'id','secret':'fixture'}],'subscriptions':[{'id':'id','protocols':['naive','vless']},{'id':'other','protocols':[]}],'unknown':{'keep':True}}
initial=copy.deepcopy(state)
n=0
def random(nbytes):
 global n
 b=bytes((n+i)%256 for i in range(nbytes));n+=nbytes
 return b
def uuid4(): return uuid.UUID(bytes=random(16),version=4)
def save(d):
 global state
 state=copy.deepcopy(d)
outputs=[]
occupied={2400,8890,3000}
ns=dict(json=json,copy=copy,re=re,USERS='fixture',open=lambda *a,**kw:io.StringIO(json.dumps(state)),HYSTERIA_PORT=8443,TUIC_PORT=9443,BASE_PORT=2399,BASE_STATS=8889,MAX_USERS=32,port_in_use=lambda p:p in occupied,save=save,remove_old_units=lambda d:None,run=lambda *a,**kw:types.SimpleNamespace(returncode=0),apply=lambda *a:None,collect_traffic=lambda *a:None,XRAY_TLS_SYNC='fixture',onyx_awg=types.SimpleNamespace(PROTOCOLS=('awg20','awg31')),secrets=types.SimpleNamespace(token_hex=lambda b:random(b).hex()),uuid=types.SimpleNamespace(uuid4=uuid4),time=types.SimpleNamespace(time=lambda:1700000000),print=lambda s:outputs.append(json.loads(s)))
funcs=[x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name in ('load','alloc_ports','add','add_json','delete','edit_user')]
exec(compile(ast.Module(body=funcs,type_ignores=[]),'<manager pure fixture>','exec'),ns)
normalized=ns['load']()
cases=[]
def step(op,req):
 row={'op':op,'request':req};outputs.clear()
 try:
  if op=='add':ns['add_json'](req);row['result']=outputs[-1]
  if op=='edit':ns['edit_user'](**req);row['result']={'ok':True}
  if op=='delete':row['result']={'deleted':ns['delete'](req['uid'])}
 except (ValueError,RuntimeError) as e:row['error']=str(e)
 row['state']=ns['load']()
 cases.append(row)
for p in ['web','mtproto','vless','hysteria','tuic']:
 step('add',{'protocol':p,'name':' Тест '+p+' ','devices':'3','port':3001})
uid=cases[0]['result']['id']
step('edit',{'uid':uid,'name':' Новое имя '})
step('edit',{'uid':uid,'enabled':False})
step('edit',{'uid':'sub-vless','enabled':False})
step('add',{'protocol':'mtproto','name':'MT','port':3000})
step('add',{'protocol':'mtproto','name':'MT','devices':21})
step('add',{'protocol':'mtproto','name':'MT','port':'wrong'})
step('add',{'protocol':'mtproto','name':'MT','port':600})
step('add',{'protocol':'unknown','name':'T'})
step('add',{'protocol':'web','name':''})
step('delete',{'uid':'sub-vless'})
step('delete',{'uid':uid})
step('delete',{'uid':uid})
out.write_text(json.dumps({'initial':initial,'normalized':normalized,'occupied':sorted(occupied),'cases':cases},ensure_ascii=False,indent=2)+'\n')
