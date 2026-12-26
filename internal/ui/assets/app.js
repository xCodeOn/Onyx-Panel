
/* Small animated toast: one shared stack at the top of the screen. */
function onyxToast(message,type){type=type==='err'?'err':'ok';
  let box=document.getElementById('onyxToasts');
  if(!box){box=document.createElement('div');box.id='onyxToasts';box.className='onyx-toasts';box.setAttribute('role','status');document.body.append(box)}
  const t=document.createElement('div');t.className='onyx-toast '+type;
  t.innerHTML='<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'+(type==='ok'?'<path d="m4 12.5 5 5L20 6.5"/>':'<path d="M12 9v5"/><path d="M12 3 2.5 20h19L12 3Z"/><path d="M12 17h.01"/>')+'</svg><span></span>';
  t.querySelector('span').textContent=String(message||'Готово');
  box.append(t);
  requestAnimationFrame(()=>t.classList.add('show'));
  setTimeout(()=>{t.classList.remove('show');setTimeout(()=>t.remove(),300)},4200);
  while(box.children.length>3)box.firstElementChild.remove();
}
/* Animated service-restart overlay with a spinning ring. */
function onyxOps(title,text){
  let ov=document.getElementById('onyxOps');
  if(!ov){ov=document.createElement('div');ov.id='onyxOps';ov.className='onyx-ops';
    ov.innerHTML='<div class="onyx-ops-card"><svg class="onyx-ops-ring" viewBox="0 0 56 56" aria-hidden="true"><circle class="bg" cx="28" cy="28" r="24"/><circle class="fg" cx="28" cy="28" r="24"/></svg><h3></h3><p></p></div>';
    document.body.append(ov)}
  ov.querySelector('h3').textContent=title;ov.querySelector('p').textContent=text||'';
  requestAnimationFrame(()=>ov.classList.add('show'));return ov}
function onyxOpsClose(){const ov=document.getElementById('onyxOps');if(ov){ov.classList.remove('show');setTimeout(()=>ov.remove(),250)}}
document.addEventListener('click',async e=>{const b=e.target.closest('[data-service-restart]');if(!b)return;
  const target=b.dataset.serviceRestart;
  const ok=await onyxConfirm(target==='panel'?'Перезапустить панель? Интерфейс будет недоступен несколько секунд, затем страница обновится сама.':'Перезапустить модули — Xray, релей и MTProxy? Клиентские подключения кратко оборвутся.',{ok:'Перезапустить'});
  if(!ok)return;
  const modal=onyxOps(target==='panel'?'Перезапуск панели':'Перезапуск модулей','Выполняем…');
  const p=modal.querySelector('p');
  try{
    const r=await fetch(b.dataset.url,{method:'POST',headers:{'X-Onyx-Async':'1'},body:new URLSearchParams({csrf:b.dataset.csrf,target})});
    let res;try{res=await r.json()}catch(e2){throw new Error('Панель вернула некорректный ответ.')}
    if(!r.ok||!res.ok)throw new Error(res.message||'Не удалось запустить перезапуск.');
    if(target==='panel'){
      p.textContent='Служба перезапускается — ждём возврата…';
      const t0=Date.now();
      while(Date.now()-t0<90000){
        await new Promise(s=>setTimeout(s,1200));
        try{const h=await fetch(b.dataset.url.replace(/service-restart$/,'__health'),{cache:'no-store'});
          if(h.ok&&!h.redirected)break}catch(e3){}}
      onyxOpsClose();onyxToast('Панель перезапущена.');setTimeout(()=>location.reload(),500);
    }else{
      p.textContent='Перезапускаем службы…';
      const st=b.dataset.url.replace(/service-restart$/,'restart-status');
      const t0=Date.now();let finished=false;
      while(Date.now()-t0<120000){
        await new Promise(s=>setTimeout(s,1500));
        try{const s2=await fetch(st,{cache:'no-store'});if(!s2.ok||s2.redirected)continue;
          const d=await s2.json();
          if(d.message)p.textContent=d.message;
          if(d.phase==='done'){onyxOpsClose();onyxToast(d.message||'Модули перезапущены.');finished=true;setTimeout(()=>location.reload(),500);break}
          if(d.phase==='failed'){onyxOpsClose();onyxToast(d.message||'Ошибка перезапуска.','err');finished=true;break}}catch(e3){}}
      if(!finished){onyxOpsClose();onyxToast('Перезапуск не подтвердился. Проверьте службы.','err')}
    }
  }catch(e){onyxOpsClose();onyxToast(e.message,'err')}
});
async function onyxCopy(text,container=document.body){try{await navigator.clipboard.writeText(text);return}catch(e){}const prior=document.activeElement,x=document.createElement('textarea');x.value=text;x.setAttribute('aria-label','Копирование ссылки');x.style.position='fixed';x.style.opacity='0';container.appendChild(x);try{x.focus();x.select();if(!document.execCommand('copy'))throw new Error('Clipboard unavailable')}finally{x.remove();if(prior?.isConnected)prior.focus()}}
document.addEventListener('click',async e=>{const b=e.target.closest('[data-copy]');if(b&&!b.disabled){const old=b.innerHTML;b.disabled=true;try{await onyxCopy(b.dataset.copy,b.closest('dialog')||document.body);b.textContent=b.classList.contains('icon-btn')?'✓':'✓ Скопировано'}catch(err){b.textContent=b.classList.contains('icon-btn')?'!':'Не удалось скопировать'}finally{setTimeout(()=>{b.innerHTML=old;b.disabled=false},1600)}}const close=e.target.closest('[data-close-dialog]');if(close){const d=close.closest('dialog');d.close();const frame=d.querySelector('iframe');if(frame){frame.removeAttribute('srcdoc')}}});
/* Themed confirm dialog replacing window.confirm across the panel */
(function(){
  if(document.getElementById('onyxConfirmDlg'))return;
  const d=document.createElement('dialog');d.id='onyxConfirmDlg';
  d.innerHTML='<div class="dialog-head"><h2 id="onyxConfirmTitle"></h2></div><p id="onyxConfirmMsg"></p><form method="dialog"><div class="actions onyx-confirm-actions"><button value="cancel">Отмена</button><button class="primary" id="onyxConfirmOk" value="ok">Подтвердить</button></div></form>';
  document.body.append(d);
})();
function onyxConfirm(message,opts){opts=opts||{};return new Promise(resolve=>{
  const d=document.getElementById('onyxConfirmDlg');
  document.getElementById('onyxConfirmTitle').textContent=opts.title||'Подтвердите действие';
  document.getElementById('onyxConfirmMsg').textContent=message||'Вы уверены?';
  const ok=document.getElementById('onyxConfirmOk');ok.textContent=opts.ok||'Подтвердить';
  ok.classList.toggle('danger',Boolean(opts.danger));
  d.returnValue='';d.addEventListener('close',()=>resolve(d.returnValue==='ok'),{once:true});
  d.showModal();
})}
document.addEventListener('submit',async e=>{const f=e.target.closest('form[data-confirm]');if(!f||f.matches('[data-client-action]'))return;const act=new URL(f.action,location.href).pathname;if(['delete-user','subscription-action','openflux-profile'].some(s=>act.endsWith('/'+s)))return;e.preventDefault();if(!(await onyxConfirm(f.dataset.confirm,{danger:true})))return;f.submit()});
/* Themed dropdowns over native selects */
(function(){
const CHEV='<svg class="ico selx-caret" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>';
function build(sel){
  if(sel.dataset.selxDone)return;sel.dataset.selxDone="1";
  const wrap=document.createElement("div");wrap.className="selx";if(sel.id)wrap.dataset.for=sel.id;
  sel.parentNode.insertBefore(wrap,sel);wrap.appendChild(sel);
  sel.classList.add("selx-native");sel.setAttribute("tabindex","-1");sel.setAttribute("aria-hidden","true");
  const btn=document.createElement("button");btn.type="button";btn.className="selx-trigger";
  btn.setAttribute("aria-haspopup","listbox");btn.setAttribute("aria-expanded","false");
  if(sel.getAttribute("aria-label"))btn.setAttribute("aria-label",sel.getAttribute("aria-label"));
  const label=document.createElement("span");label.className="selx-label";
  btn.append(label);btn.insertAdjacentHTML("beforeend",CHEV);wrap.append(btn);
  const pop=document.createElement("div");pop.className="selx-pop";pop.setAttribute("role","listbox");wrap.append(pop);
  let act=-1,openFlag=false;
  function render(){
    const cur=sel.value,curOpt=sel.selectedOptions[0];
    label.textContent=curOpt?curOpt.textContent:"";
    pop.innerHTML="";
    [...sel.options].forEach(o=>{
      const el=document.createElement("div");
      el.className="selx-opt"+(o.value===cur?" sel":"")+(o.disabled?" dis":"");
      el.setAttribute("role","option");el.setAttribute("aria-selected",o.value===cur?"true":"false");
      el.textContent=o.textContent;
      if(!o.disabled)el.addEventListener("click",()=>{if(sel.value!==o.value){sel.value=o.value;sel.dispatchEvent(new Event("change",{bubbles:true}))}closePop()});
      pop.append(el);
    });
  }
  function rectBelowViewport(){const r=btn.getBoundingClientRect();return r.bottom+300>window.innerHeight&&r.top>340}
  function openPop(){
    document.querySelectorAll(".selx.open").forEach(x=>{if(x!==wrap)x.classList.remove("open")});
    render();wrap.classList.add("open");openFlag=true;btn.setAttribute("aria-expanded","true");
    const selOpt=pop.querySelector(".selx-opt.sel");act=selOpt?[...pop.children].indexOf(selOpt):0;
    if(selOpt)selOpt.scrollIntoView({block:"nearest"});
    if(rectBelowViewport())wrap.classList.add("up");else wrap.classList.remove("up");
  }
  function closePop(refocus){
    wrap.classList.remove("open");openFlag=false;btn.setAttribute("aria-expanded","false");
    if(refocus)btn.focus({preventScroll:true});
  }
  btn.addEventListener("click",()=>{openFlag?closePop():openPop()});
  wrap.addEventListener("keydown",e=>{
    if(e.key==="Escape"){if(wrap.classList.contains("open")){e.preventDefault();closePop(true)}return}
    const items=[...pop.querySelectorAll(".selx-opt:not(.dis)")];
    if(!wrap.classList.contains("open")){
      if(e.key==="ArrowDown"||e.key==="ArrowUp"){e.preventDefault();openPop()}
      return
    }
    if(e.key==="ArrowDown"||e.key==="ArrowUp"){e.preventDefault();if(!items.length)return;act=e.key==="ArrowDown"?Math.min(act+1,items.length-1):Math.max(act-1,0);items.forEach((el,i)=>el.classList.toggle("act",i===act));items[act].scrollIntoView({block:"nearest"});return}
    if(e.key==="Home"||e.key==="End"){e.preventDefault();act=e.key==="Home"?0:items.length-1;items.forEach((el,i)=>el.classList.toggle("act",i===act));items[act].scrollIntoView({block:"nearest"});return}
    if(e.key==="Enter"||e.key===" "){e.preventDefault();if(items[act])items[act].click()}
  });
  document.addEventListener("click",e=>{if(openFlag&&!wrap.contains(e.target))closePop()});
  document.addEventListener("keydown",e=>{if(e.key==="Escape"&&wrap.classList.contains("open"))closePop()});
  sel.addEventListener("change",render);
  new MutationObserver(render).observe(sel,{childList:true});
  render();
  if(sel.hasAttribute("data-selx-lock"))lockWidth();
  function lockWidth(){
    const freeze=()=>{
      const longest=[...sel.options].reduce((a,o)=>o.textContent.length>(a?a.textContent.length:0)?o:a,null);
      if(!longest)return;
      // Замер по клону триггера вне дерева: блок может быть скрыт (свёрнутая карточка), и живой замер даст ноль.
      // Класс audit-filter нужен, чтобы контекстные правила (.audit-filter .selx-trigger) применились и к клону.
      const box=document.createElement("div");
      box.className="audit-filter";
      box.style.cssText="position:absolute;left:-99999px;top:0;width:max-content";
      const clone=btn.cloneNode(true);
      clone.querySelector(".selx-label").textContent=longest.textContent;
      box.appendChild(clone);
      document.body.appendChild(box);
      const w=box.getBoundingClientRect().width;
      box.remove();
      if(w>0)wrap.style.width=Math.ceil(w)+"px";
    };
    (document.fonts&&document.fonts.ready)?document.fonts.ready.then(freeze):freeze();
  }
}
document.querySelectorAll("select").forEach(build);
new MutationObserver(muts=>{muts.forEach(m=>{m.addedNodes.forEach(n=>{if(n.nodeType===1&&!(n.closest&&n.closest("[data-live-block]"))){if(n.matches("select"))build(n);n.querySelectorAll("select").forEach(build)}})})}).observe(document.body,{childList:true,subtree:true});
/* Кнопка обновления дашборда: иконка крутится две секунды после клика */
document.addEventListener("click",e=>{const b=e.target.closest("#refreshDashboard");if(!b)return;b.classList.add("spin2");clearTimeout(b._onyxSpin);b._onyxSpin=setTimeout(()=>b.classList.remove("spin2"),2000)});
})();