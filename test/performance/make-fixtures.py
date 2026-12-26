#!/usr/bin/env python3
import base64,hashlib,hmac,json,os,pathlib,shutil,sys,time,uuid
out=pathlib.Path(sys.argv[1]).resolve()
now=int(time.time())
root=out/'source'
if root.exists():shutil.rmtree(root)
root.mkdir(parents=True,exist_ok=True)
password="fixture-not-real-password"
salt=bytes(range(16));key=bytes(range(32))
hashval=base64.b64encode(salt+hashlib.scrypt(password.encode(),salt=salt,n=16384,r=8,p=1,dklen=32)).decode()
def put(name,value):
 p=root/name;p.parent.mkdir(parents=True,exist_ok=True)
 if isinstance(value,bytes):p.write_bytes(value)
 elif isinstance(value,str):p.write_text(value)
 else:p.write_text(json.dumps(value,ensure_ascii=False))
 p.chmod(0o600)
users=[];traffic={};subs=[]
for i in range(48):
 uid=f'{i+1:016x}';proto=['vless','hysteria','tuic'][i%3]
 user={'id':uid,'name':f'Клиент {i+1:02d}','protocol':proto,'secret':str(uuid.UUID(int=i+1)),'enabled':i%7!=0,'backend_port':{'vless':443,'hysteria':8443,'tuic':9443}[proto],'created_at':now-86400+i}
 if i>=32:
  subidx=(i-32)//2
  sid=f'{100+subidx:016x}'
  user['subscription_id']=sid
 users.append(user)
 traffic[uid]={'up':1024*(i+1),'down':2048*(i+1),'last_change':now-5,'service_active':i%7!=0}
for i in range(8):
 sid=f'{100+i:016x}';ids=[users[32+2*i]['id'],users[33+2*i]['id']]
 subs.append({'id':sid,'name':f'Подписка {i+1}','token':f'fake-sub-{i+1:02d}','protocols':['vless','hysteria'],'enabled':True,'profile_ids':ids,'max_devices':2,'devices':[{'id':f'dev-{i}','name':'Phone','revoked':False,'last_seen':now-5}],'created_at':now-1000+i})
put('var/lib/onyx-panel/data.json',{'admin':{'user':'fixture','hash':hashval},'backups':{'mode':'off'},'telegram':{},'expires':{},'audit':[]})
put('var/lib/onyx-panel/session.key',key)
put('etc/onyx-panel/users.json',{'users':users,'subscriptions':subs})
put('etc/onyx-panel/version','3.1.5\n')
put('etc/onyx-panel/primary-secret','0123456789abcdef0123456789abcdef')
put('etc/onyx-panel/xray-path','/vless-0123456789abcdef01234567')
put('var/lib/onyx-panel/traffic.json',traffic)
hist=[{'time':now-10*(359-i),'up_rate':8192+i*19,'down_rate':16384+i*12,'cpu':36} for i in range(360)]
latest={'time':now,'traffic_fresh':True,'up_rate':8192,'down_rate':16384,'cpu':36,'cores':4,'ram_used':1073741824,'ram_total':4294967296,'disk_used':21474836480,'disk_total':53687091200,'swap_used':0,'swap_total':0,'uptime':86400,'load':[.4,.3,.2],'services':{k:{'state':'active'} for k in ('xray','relay','awg','openflux','caddy','panel')}}
put('var/lib/onyx-panel/metrics.json',{'latest':latest,'history':hist,'rollup':[]})
put('var/lib/onyx-panel-update/status.json',{'phase':'idle','latest':'3.1.5','current':'3.1.5','available':False})
put('var/lib/onyx-panel/nodes-traffic.json',{'points':[]})
for engine in ('python','go'):
 dst=out/engine
 if dst.exists():shutil.rmtree(dst)
 shutil.copytree(root,dst)
payload=f'{now}-'+('a'*32)+'-admin';mac=hmac.new(key,payload.encode(),hashlib.sha256).hexdigest()
(out/'fixture.json').write_text(json.dumps({'cookie':'sid='+payload+'.'+mac,'password':password,'user':'fixture','profiles':48,'subscriptions':8,'history':360,'created':now}))
