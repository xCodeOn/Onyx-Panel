#!/usr/bin/env python3
"""Regenerate static design assets/templates from the *pinned* Onyx 3.1.5 baseline.

Development-only tool: no Python required at runtime, all files embedded in Go.
The caller supplies a trusted local baseline checkout; no network or writes there.
"""
import argparse, ast, json, pathlib, shutil, sys, tarfile, datetime
p=argparse.ArgumentParser()
p.add_argument('baseline',type=pathlib.Path)
args=p.parse_args()
sys.path.insert(0,str(args.baseline.resolve()))
# No import-time system modifications exist in the baseline's UI modules.
import onyx_ui as u
import onyx_i18n as i18n

BASE=pathlib.Path(__file__).resolve().parents[1]
A,T,TEST=BASE/'assets',BASE/'templates',BASE/'testdata'
for d in (A,T,TEST): d.mkdir(parents=True,exist_ok=True)
PATH='/ZZONYXPATHzz'
TITLE='ZZONYXTITLEzz'
BODY='ZZONYXBODYzz'
CSRF='ZZONYXCSRFzz'
VERSION='ZZONYXVERSIONzz'
ROLE='ZZONYXROLEzz'
u._VERSION_CACHE=VERSION
def write(dest,content):
    dest.write_text(content,encoding='utf-8')
def out(name,content):
    write(T/name,content)
write(A/'app.css',u.CSS)
write(A/'app.js',u.COMMON_JS_BODY)
write(A/'translation.json',json.dumps(i18n.PAIRS,ensure_ascii=False,indent=2)+'\n')
write(A/'translation-rules.json',json.dumps([[r.pattern,v] for r,v in i18n.EXTRA_RULES],ensure_ascii=False,indent=2)+'\n')

# A single template per functional shell. Role variants preserve conditional
# rendering from the original; nav selection is emitted natively at runtime.
layout=u.page_layout(TITLE,BODY,PATH,'none','unused',CSRF,'admin')
import re
layout=layout.replace('<body data-role="admin"',f'<body data-role="{ROLE}"',1)
layout=re.sub(r'(<nav class="nav-primary" aria-label="Разделы панели">).*?(</nav>)',r'\1ZZONYXNAVzz\2',layout,count=1)
layout=layout.replace(u.restart_buttons(PATH,CSRF),'ZZONYXRESTARTzz',1)
layout=layout.replace(u.bell_button(PATH,CSRF,'admin'),'ZZONYXBELLzz',1)
out('layout.html',layout)
out('restart.html',u.restart_buttons(PATH,CSRF))
out('bell.html',u.bell_button(PATH,CSRF,'admin'))

for totp in (False,True):out('login-totp.html' if totp else 'login.html',u.login_ui(PATH,totp))
out('updates.html',u.updates_ui(PATH,CSRF,VERSION))
out('logs.html',u.logs_ui(PATH,CSRF))
diag_state={'checks':[], 'sentinel':'ZZONYXDIAGzz'}
diag=u.diagnostics_ui(PATH,CSRF,diag_state)
diag=diag.replace(json.dumps(diag_state,ensure_ascii=True),'ZZONYXDIAGSTATEzz')
empty='<p class="empty">Нажмите «Запустить проверку» — панель прогонит чеклист и покажет результат по пунктам.</p>'
assert empty in diag
out('diagnostics.html',diag.replace(empty,'ZZONYXDIAGCHECKSzz',1))
out('dashboard-shell.html',u.dashboard_page(BODY,PATH,CSRF))
out('public-shell.html',u._public_document(TITLE,BODY))
out('status-shell.html',u._public_document('Статус',BODY).replace('<meta name="viewport"', '<meta http-equiv="refresh" content="60"><meta name="viewport"'))
write(A/'public.css',u.PUBLIC_CSS)

# Extract native icon paths via the baseline function. Their HTML is trusted.
tree=ast.parse((args.baseline/'onyx_ui.py').read_text(encoding='utf-8'))
iconfn=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=='icon')
keys=next(x.value.keys for x in iconfn.body if isinstance(x,ast.Assign) and isinstance(x.value,ast.Dict))
icons={x.value:u.icon(x.value) for x in keys}
write(A/'icons.json',json.dumps(icons,ensure_ascii=False,indent=2)+'\n')
# Dashboard final layout positions and static markup unchanged. Formatted values
# become explicit numbered fields. Go computes every field from actual data.
dashfn=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=='dashboard_body')
returned=next(x.value for x in dashfn.body if isinstance(x,ast.Return))
assert isinstance(returned,ast.JoinedStr)
parts=[]; fields=[]
for node in returned.values:
    if isinstance(node,ast.Constant):parts.append(node.value)
    elif isinstance(node,ast.FormattedValue):
        assert node.format_spec is None
        parts.append('ZZONYXDASH%03dzz'%len(fields))
        fields.append(ast.unparse(node.value))
    else: raise TypeError(node)
out('dashboard-body.html',''.join(parts))
write(T/'dashboard-fields.json',json.dumps(fields,ensure_ascii=False,indent=2)+'\n')

# Byte-comparison golden fixtures; deterministic sentinel version and safe request values.
test_path='/panel-test-1234'; test_csrf='a123b456'; test_version='3.1.5'
u._VERSION_CACHE=test_version
for name,body in (
    ('login.html',u.login_ui(test_path)),
    ('login-totp.html',u.login_ui(test_path,True)),
    ('layout-admin.html',u.page_layout('Дашборд','<div>test</div>',test_path,'dashboard','local.test',test_csrf,'admin')),
    ('layout-observer.html',u.page_layout('Клиенты','<div>observer</div>',test_path,'users','local.test',test_csrf,'observer')),
    ('layout-empty-csrf.html',u.page_layout('Диагностика','<p>empty</p>',test_path,'diagnostics','local.test','','admin')),
    ('logs.html',u.logs_ui(test_path,test_csrf)),('updates.html',u.updates_ui(test_path,test_csrf,test_version)),
    ('diagnostics-empty.html',u.diagnostics_ui(test_path,test_csrf,{})),
    ('diagnostics-checks.html',u.diagnostics_ui(test_path,test_csrf,{'checks':[{'key':'cpu','label':'Нагрузка'}]})),
    ('dashboard-shell.html',u.dashboard_page('<div>server content</div>',test_path,test_csrf)),
):
    write(TEST/name,body)
i18n.set_request('en-US,en;q=0.8')
for name in ['login.html','login-totp.html','layout-admin.html','updates.html','logs.html','diagnostics-checks.html']:
    write(TEST/(name.removesuffix('.html')+'.en.html'),i18n.document((TEST/name).read_text()))
