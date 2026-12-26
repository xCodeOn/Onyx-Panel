"""Generate golden fixtures from untouched public 3.1.5 baseline.
Only pure functions, no network/privileged calls. Python is test tooling only.
Usage: python3 generate.py /path/to/onyx-go-migration/baseline
"""
import sys,json,uuid,pathlib,copy
sys.path.insert(0,str(pathlib.Path(sys.argv[1]).resolve()))
import onyx_subscriptions as s
import onyx_routing as r
p=pathlib.Path(__file__).parent
n=0
def random(nbytes):
 global n
 values=bytes((n+i)%256 for i in range(nbytes))
 n+=nbytes
 return values
s.secrets.token_hex=lambda size:random(size).hex()
s.uuid.uuid4=lambda:uuid.UUID(bytes=random(16),version=4)
s.time.time=lambda:1700000000
data={'users':[{'id':'legacy','protocol':'web','custom':{'hello':[1,'x']}}], 'unknown':'preserved'}
steps=[]
def step(mode, req):
 global data
 prior=copy.deepcopy(data)
 try:
  current, response=getattr(s,mode)(data,req)
  assert data==prior
  data=current
  steps.append(dict(mode=mode,req=req,data=data,response=response))
 except s.SubscriptionError as err:
  assert data==prior
  steps.append(dict(mode=mode,req=req,error=str(err),status=err.status,code=err.code))
step('mutate',{'operation':'create','name':'  Тест  ','max_devices':1,'protocols':['vless','hysteria','vless']})
sid=data['subscriptions'][0]['id'];token=data['subscriptions'][0]['token']
step('issue',{'token':token,'hwid':'BAD'})
step('issue',{'token':token,'hwid':'test-hwid-one'})
did=data['subscriptions'][0]['devices'][0]['id']
step('issue',{'token':token,'hwid':'test-hwid-one'})
step('issue',{'token':token,'hwid':'test-hwid-two'})
step('mutate',{'operation':'update','id':sid,'name':'Новое','protocols':['tuic','vless']})
step('mutate',{'operation':'set-enabled','id':sid,'enabled':False})
step('issue',{'token':token,'hwid':'test-hwid-one'})
step('mutate',{'operation':'toggle','id':sid})
step('mutate',{'operation':'revoke','id':sid,'device_id':did})
step('issue',{'token':token,'hwid':'test-hwid-one'})
step('mutate',{'operation':'allow','id':sid,'device_id':did})
step('issue',{'token':token,'hwid':'test-hwid-one'})
step('mutate',{'operation':'update','id':sid,'max_devices':0})
step('issue',{'token':token})
step('issue',{'token':token,'hwid':'ignored'})
step('mutate',{'operation':'rotate','id':sid})
step('issue',{'token':token})
step('issue',{'token':data['subscriptions'][0]['token']})
step('mutate',{'operation':'delete','id':sid})
(p/'subscriptions.json').write_text(json.dumps(steps,ensure_ascii=False,indent=2)+'\n')
routes=[]
for req in [{},{'direct_ips':['1.2.3.4',' geoip:private '],'direct_domains':['domain:рф','DOMAIN:РФ','xn—p1ai','example.com'],'ipv4_domains':['domain:a'],'block_torrents':True},{'direct_ips':[str(x) for x in range(90)]},{'direct_domains':['ok','invalid domain']},{'direct_domains':['bad;value']},{'direct_ips':None,'ipv4_domains':'wrong','block_torrents':'true'}]:
 try:
  out,rules=r.xray_additions(req);routes.append(dict(request=req,normalized=r.normalize(req),outbounds=out,rules=rules))
 except r.RoutingError as err:routes.append(dict(request=req,error=str(err)))
(p/'routing.json').write_text(json.dumps(routes,ensure_ascii=False,indent=2)+'\n')
import onyx_awg as awg
import onyx_reality as re
u=dict(id='0123456789abcdef',protocol='awg31',secret='A'*43+'=',public_key='B'*43+'=',preshared_key='C'*43+'=',server_private_key='D'*43+'=',server_public_key='E'*43+'=',backend_port=52000,awg_network='10.80.1.0/30',address='10.80.1.2/32',server_address='10.80.1.1/30',awg_interface='wa0123456789a',awg_schema=2,awg_parameters={'Jc':4,'Jmin':50,'Jmax':100,'S1':30,'S2':90,'S3':20,'S4':15,'H1':100,'H2':200,'H3':300,'H4':400,'I1':'<r 64>','HeaderProtectionKey':'F'*43+'=','ContentPaddingAddition':'8-20','RekeyAfterTime':'100-140','RekeyTimeout':'3-7','RejectAfterTime':'170-200','KeepaliveTimeout':'8-11','MaxHandshakeAttempts':'15-30','RandomTrailers':'on','DisableCookies':'on'})
awg._client_dns=lambda u:'1.1.1.1, 1.0.0.1'
awg_golden=[]
for protocol in ['awg31','awg20']:
 row=dict(u,protocol=protocol)
 if protocol=='awg20':row['awg_parameters']={k:v for k,v in row['awg_parameters'].items() if k in ['Jc','Jmin','Jmax','S1','S2','S3','S4','H1','H2','H3','H4']}
 awg._validate_user(row)
 awg_golden.append({'user':row,'server':awg._server_config(row),'client':awg.client_config(row,'example.test','Тест'),'mtu':awg._mtu(row),'interface':awg._interface(row['id']),'network':awg._allocate_network([row]),'service':awg.service_for(row)})
(p/'awg.json').write_text(json.dumps(awg_golden,ensure_ascii=False,indent=2)+'\n')
state={'enabled':True,'port':'2053','dest':'mask.example.test:443','server_names':['MASK.EXAMPLE.TEST'],'private_key':'A'*43+'=','public_key':'B'*43+'=','short_ids':['00112233',''],'future':{'keep':True}}
pusers=[{'id':'one','secret':'test-id','protocol':'vless','enabled':True},{'id':'two','secret':'disabled','protocol':'vless','enabled':False},{'id':'three','secret':'test','protocol':'hysteria'}]
validated=re.validate(dict(state));r_golden={'state':state,'validated':validated,'users':pusers,'inbound':re.inbound(validated,pusers),'link':re.link(validated,'test-id','Тест · Reality',host='panel.example.test',fp='chrome')}
(p/'reality.json').write_text(json.dumps(r_golden,ensure_ascii=False,indent=2)+'\n')
import ast,types,urllib.parse,time,secrets,os
import onyx_nodes as nodes
import onyx_bypass as bypass
os.environ['TZ']='UTC'
if hasattr(time,'tzset'):time.tzset()
now=1700000000
location={'country_code':'DE','country_name':'Германия','name':'Франкфурт'}
bypass_state={'fragment':'strong','fp_rotation':True,'fp_pool':['chrome','safari','firefox','safari'],'least_ping':True,'hopping_ports':[3001,3000,3001,443,52000]}
domain='panel.example.test';mtproto_host='192.0.2.44';xray_path='/vless-0123456789abcdef01234567'
ns={'DOMAIN':domain,'MTPROTO_HOST':mtproto_host,'HYSTERIA_PORT':8443,'TUIC_PORT':9443,'LOCATION_FILE':'fixture','load':lambda:{'bypass':bypass_state},'users':lambda:[x['user'] for x in awg_golden], 'node_api':types.SimpleNamespace(location_prefix=nodes.location_prefix,load_location=lambda p:location),'bypass_api':types.SimpleNamespace(normalize=bypass.normalize,fp_for=lambda uid,state:bypass.fp_for(uid,state,now)), 'awg':types.SimpleNamespace(PROTOCOLS=awg.PROTOCOLS,client_config=awg.client_config),'secrets':secrets,'quote':urllib.parse.quote,'urlencode':urllib.parse.urlencode,'xray_path':lambda:xray_path}
tree=ast.parse((pathlib.Path(sys.argv[1])/'panel.py').read_text())
selected=[f for f in tree.body if isinstance(f,ast.FunctionDef) and f.name in ['web_link','mtproto_link','proxy_link']]
exec(compile(ast.Module(body=selected,type_ignores=[]),'<baseline pure proxy_link>','exec'),ns)
proxy_users=[{'protocol':'web','secret':'fixtureweb','name':'Имя'}, {'protocol':'mtproto','secret':'00' * 16,'backend_port':2398},{'protocol':'mtproto','secret':'dd'+'00'*16,'backend_port':2399},{'protocol':'vless','secret':'placeholder-1','id':'fixture-vless','name':'Сервер'}, {'protocol':'vless','secret':'placeholder-2','id':'fixture-vless-two','name':'🌐 Особое'},{'protocol':'hysteria','secret':'placeholder-3','name':'🇩🇪 Custom label'}, {'protocol':'tuic','secret':'placeholder-4','name':'Имя'}]+[x['user'] for x in awg_golden]+[{'protocol':'unknown','secret':'x'},{'protocol':'awg31','secret':'missing'}]
gold=[]
for user in proxy_users:
 config={'Domain':domain,'MTProtoHost':mtproto_host,'XrayPath':xray_path,'LocationPrefix':nodes.location_prefix(location),'Fingerprint':bypass.fp_for(user.get('id') or user['secret'],bypass_state,now),'HysteriaPort':8443,'TUICPort':9443}
 row={'user':user,'config':config}
 try:row['output']=ns['proxy_link'](user.get('protocol','web'),user.get('secret',''),user.get('backend_port',443),user.get('name','Proxy'),user.get('username',''),user.get('id',''))
 except RuntimeError as err:row['error']=str(err)
 gold.append(row)
(p/'proxy_links.json').write_text(json.dumps({'users':[x['user'] for x in awg_golden],'cases':gold},ensure_ascii=False,indent=2)+'\n')
bypass_golden={'state':bypass_state,'normalized':bypass.normalize(bypass_state),'fingerprint':bypass.fp_for('fixture-vless',bypass_state,now),'now':now,'location':location,'location_prefix':nodes.location_prefix(location),'form_cases':[]}
for form in [{'fragment':'light','fp_pool':'edge,random,edge','hopping_ports':'3004,3005','ipv6':True},{'fragment':'bad'},{'fp_pool':'not-a-browser'},{'hopping_ports':'3001,3001'},{'hopping_ports':'443'}]:
 try:bypass_golden['form_cases'].append({'form':form,'output':bypass.apply_form(bypass_state,form)})
 except bypass.BypassError as err:bypass_golden['form_cases'].append({'form':form,'error':str(err)})
(p/'bypass.json').write_text(json.dumps(bypass_golden,ensure_ascii=False,indent=2)+'\n')
