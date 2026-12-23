const $ = s => document.querySelector(s);
const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const statusNames = {active:'Согласовано', drift:'Расхождение', paused:'Без профиля', conflict:'Проверить'};
const titles = {incidents:'Инциденты',people:'Инженеры',clients:'Клиенты',log:'Журнал изменений'};
const actionNames = {create:'Новый инженер', group:'Новый клиент', assign:'Смена назначений', pause:'Отзыв доступа MSP'};
let data, tab='people', selected='', active, assigned, filter='all', leftQuery='', busy=false, pending, dirty=false;
let token=sessionStorage.getItem('msp'), timer;
function notice(msg='',error=false){
  $('#message').textContent=msg; $('#message').className=error?'error':'success';
}
function exit(msg=''){
  clearTimeout(timer); sessionStorage.removeItem('msp'); token=null;
  if($('#dialog').open) $('#dialog').close();
  pending=null; data=null; dirty=false; active=null; assigned=null;
  $('#app').hidden=true; $('#content').replaceChildren(); $('#auth').hidden=false;
  $('#login').reset(); $('#loginerror').textContent=msg; $('#login input[type=password]').focus();
}
async function api(path,obj={}){
  const r=await fetch('/api/'+path,{method:'POST',headers:{'Content-Type':'application/json','X-MSP':'1',Authorization:'Bearer '+(token||'')},body:JSON.stringify(obj)});
  const answer=await r.json().catch(()=>({error:'Некорректный ответ сервера. Проверьте соединение.'}));
  if(r.status===401 && path!=='login') exit(answer.error);
  if(!r.ok) throw Error(answer.error||'Не удалось выполнить запрос.');
  clearTimeout(timer); timer=setTimeout(()=>exit('Сеанс завершён. Войдите снова.'),900000);
  return answer;
}
function canLeave(){return !busy && (!dirty||confirm('Оставить несохранённые изменения и продолжить?'))}
function render(){
  const engineer=!!data.username && data.username!=='admin';
  if(engineer)tab='incidents';
  $('.account').textContent=data.username||'admin';
  document.querySelectorAll('nav button').forEach(b=>b.hidden=engineer&&b.dataset.tab!=='incidents');
  dirty=false; $('#title').textContent=titles[tab]; $('#add').hidden=tab==='log';
  $('#add').textContent=tab==='people'?'+ Инженер':'+ Клиент';
  $('#status').textContent=data.profile?'MSP_Engineer':'Проверьте MSP_Engineer';
  $('#status').className=data.profile?'active':'drift';
  document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('chosen',b.dataset.tab===tab));
  if(tab==='incidents'){
    $('#add').hidden=true;
    $('#status').textContent='';
    if(engineer)showQueue(data);else loadQueue();
    return;
  }
  if(!data.profile) notice('Общий профиль изменён. Проверьте шаблон роли и привязку MSP_Engineer в Indexer.',true);
  if(tab==='log') return journal();
  const arr=tab==='people'?data.engineers:data.clients;
  if(selected!=='+'&&!arr.some(r=>r.name===selected)) selected=arr[0]?.name||'+';
  $('#content').innerHTML=`<div class="split"><aside>
    <div class="asideHead"><strong>${tab==='people'?'Инженеры':'Группы клиентов'} <span class="num">${arr.length}</span></strong>
    <input id="leftsearch" type="search" aria-label="Поиск в списке" placeholder="Поиск по имени" value="${esc(leftQuery)}"></div>
    <div id="list"></div></aside><article id="detail"></article></div>`;
  $('#leftsearch').oninput=e=>{leftQuery=e.target.value; list()};
  list(); if(tab==='people') editor(); else client();
}
function list(){
  const people=tab==='people', arr=people?data.engineers:data.clients;
  $('#list').innerHTML=arr.filter(i=>i.name.toLowerCase().includes(leftQuery.toLowerCase())).map(i=>`
    <button class="person ${selected===i.name?'current':''}" data-open="${esc(i.name)}">
      <span class="avatar">${esc(i.name.slice(0,2).toUpperCase())}</span><span class="identity"><b>${esc(i.name)}</b>
      <small class="${people?i.state:''}">${people?statusNames[i.state]:'Агентов · '+i.count}</small></span>
      ${people?'<span class="num" title="Назначено клиентов">'+i.clients.length+'</span>':''}
    </button>`).join('')||`<p class="empty">${arr.length?'Ничего не найдено':people?'Добавьте первого инженера. Системные записи скрыты.':'Добавьте группу клиента.'}</p>`;
}
function editor(){
  const isNew=selected==='+';
  active=data.engineers.find(r=>r.name===selected)||{name:'',clients:[],groups:[],agents:[],issues:[],missing:[]};
  assigned=new Set(active.clients.filter(n=>data.clients.some(g=>g.name===n))); filter='all';
  const blocked=active.issues.length>0||!data.profile;
  $('#detail').innerHTML=`<form id="editor">
  <div class="row"><h2>${isNew?'Новый инженер':esc(active.name)}</h2>
    ${isNew?'':`<span class="badge ${active.state}">${statusNames[active.state]}</span>`}</div>
  ${isNew?`<div class="inputs"><label>Логин<input id="name" required pattern="[a-z][a-z0-9._\\-]{1,39}" maxlength="40" placeholder="engineer01" autocomplete="off"></label>
   <label>Пароль<input type="password" id="password" required minlength="12" maxlength="72" placeholder="От 12 символов" autocomplete="new-password"></label></div>
   <p class="hint">Начните логин со строчной латинской буквы. В пароле нужны A–Z, a–z, цифра и спецсимвол.</p>`:
   `<div class="scope"><span>Indexer <b>${active.enabled?active.clients.length:'—'}</b></span><span>Manager · агенты <b>${active.agents.length}</b></span><span>Manager · группы <b>${active.groups.length}</b></span></div>`}
  ${active.state==='drift'||active.issues.length?`<div class="error">${esc(active.issues.join('. ')||'Наборы прав отличаются. Сверьте списки перед применением.')}<br>Indexer · ${esc(active.clients.join(', ')||'—')}<br>Агенты · ${esc(active.agents.join(', ')||'—')}<br>Группы · ${esc(active.groups.join(', ')||'—')}</div>`:''}
  <div class="row section"><h3>Клиенты <span id="picked" class="num"></span></h3><button type="button" class="quiet" id="addGroup">+ Клиент</button></div>
  <div class="filter"><input type="search" id="search" placeholder="Найти клиентскую группу" aria-label="Поиск клиента">
  <div class="toggle"><button type="button" id="all" class="selected">Все</button><button type="button" id="only">Выбранные</button></div></div>
  <div class="columns"><span>Группа Wazuh</span><span>Агенты</span></div><div id="checklist"></div>
  <footer>${!isNew && active.state!=='paused'&&!blocked?'<button class="danger" id="pause" type="button">Отозвать доступ MSP</button>':''}
  <span id="stats"></span><button id="save" class="primary" disabled>${isNew?'Создать инженера':'Проверить изменения'}</button></footer>
  </form>`;
  $('#editor').oninput=e=>{if(['password','name'].includes(e.target.id)) update()};
  $('#search').oninput=checks;
  $('#all').onclick=()=>{filter='all';checks()}; $('#only').onclick=()=>{filter='only';checks()};
  $('#addGroup').onclick=newClient;
  if($('#pause')) $('#pause').onclick=()=>review('pause',active.name,[]);
  $('#editor').onsubmit=e=>{e.preventDefault(); if(!$('#save').disabled)review(isNew?'create':'assign',isNew?$('#name').value:active.name,[...assigned].sort())};
  $('#checklist').onchange=e=>{
    const c=e.target; if(c.checked)assigned.add(c.value);else assigned.delete(c.value);
    c.closest('label').classList.toggle('marked',c.checked); update();
    if(filter==='only') checks();
  };
  checks(); update();
}
function checks(){
  const q=$('#search').value.trim().toLowerCase();
  $('#all').classList.toggle('selected',filter==='all');$('#only').classList.toggle('selected',filter==='only');
  $('#checklist').innerHTML=data.clients.filter(g=>(filter==='all'||assigned.has(g.name))&&g.name.toLowerCase().includes(q)).map(g=>`
   <label class="check ${assigned.has(g.name)?'marked':''}"><input type="checkbox" value="${esc(g.name)}"
   ${assigned.has(g.name)?'checked':''} ${active.issues.length||!data.profile?'disabled':''}><span>${esc(g.name)}</span><b>${g.count}</b></label>`).join('')||
   '<p class="empty">'+(data.clients.length?'В этом списке нет групп.':'Создайте первого клиента. Группа default исключена.')+'</p>';
}
function update(){
  const add=[...assigned].filter(x=>!active.clients.includes(x)).length;
  const sub=active.clients.filter(x=>!assigned.has(x)).length;
  dirty=Boolean(add+sub||$('#name')?.value||$('#password')?.value);
  $('#picked').textContent=assigned.size+' из '+data.clients.length;
  $('#stats').textContent=add+sub?'+'+add+'  /  −'+sub:'';
  $('#save').disabled=!data.profile||!!active.issues.length||!assigned.size||(!dirty&&active.state!=='drift');
}
function client(){
  const group=data.clients.find(x=>x.name===selected);
  if(!group){$('#detail').innerHTML='<h2>Пока нет клиентских групп</h2><p>Добавьте первого клиента кнопкой выше.</p>';return}
  const users=data.engineers.filter(x=>[...x.clients,...x.groups,...x.agents].includes(selected));
  $('#detail').innerHTML=`<div class="row"><h2>${esc(selected)}</h2><span class="num">Агентов · ${group.count}</span></div>
    <h3 class="section">Назначенные инженеры</h3>
    ${users.map(x=>`<button class="assignment" data-engineer="${esc(x.name)}"><b>${esc(x.name)}</b><span class="${x.state}">${statusNames[x.state]} →</span></button>`).join('')||'<p class="empty">Инженеры ещё не назначены.</p>'}
    <h3 class="section">Назначить инженера</h3><div class="filter"><select id="choose" aria-label="Выберите инженера"><option value="">Выберите инженера</option>
    ${data.engineers.filter(x=>!users.includes(x)&&x.state!=='conflict').map(x=>`<option>${esc(x.name)}</option>`).join('')}</select><button id="link" disabled class="primary">К назначениям</button></div>
    <button id="createFor" class="quiet">+ Новый инженер для этой группы</button>`;
  $('#choose').onchange=e=>$('#link').disabled=!e.target.value;
  $('#link').onclick=()=>openWith($('#choose').value);
  $('#createFor').onclick=()=>openWith('+');
}
function openWith(name){
  const group=selected; tab='people';selected=name;leftQuery='';render();assigned.add(group);checks();update();
}
function journal(){
  $('#content').innerHTML='<article class="journal"><p class="hint">Последние 200 операций панели · местное время</p>'+data.history.map(x=>`
  <details><summary><time>${new Date(x.date).toLocaleString('ru-RU')}</time><span>${esc(actionNames[x.action])}</span><b>${esc(x.name)}</b>
  <span class="${x.status==='ok'?'active':'drift'}">${{ok:'Выполнено',error:'Проверить',pending:'Нет подтверждения'}[x.status]}</span></summary>
  <p>Администратор · ${esc(x.actor)}</p><p>Было · ${esc(x.old.join(', ')||'—')}</p><p>Запрошено · ${esc(x.target.join(', ')||'—')}</p><p>${esc(x.detail)}</p></details>`).join('')+(data.history.length?'':'<p class="empty">Здесь появятся изменения, сделанные в панели.</p>')+'</article>';
}

function review(action,name,clients){
  pending={action,name,clients,revision:data.revision};
  $('#question').textContent=actionNames[action];
  $('#confirm').textContent=action==='group'?'Создать группу':action==='pause'?'Отозвать доступ MSP':'Применить';
  $('#confirm').className=action==='pause'?'danger':'primary';
  $('#modalerror').textContent='';
  $('#summary').innerHTML=action==='group'?`<label>Имя группы Wazuh<input id="group" required maxlength="128" placeholder="CL001_Alfa" autocomplete="off"></label>
   <p class="hint">Латинские буквы, цифры, точка, дефис и _. Группа создаётся без агентов и назначений.</p>`:
   `<p>Логин · <b>${esc(name)}</b></p>
    <p>Будут добавлены · <strong>${esc(clients.filter(x=>!active.clients.includes(x)).join(', ')||'—')}</strong></p>
    <p>Будут отозваны · <strong>${esc([...new Set([...active.clients,...active.agents,...active.groups])].filter(x=>!clients.includes(x)).join(', ')||'—')}</strong></p>
    <p class="hint">${action==='pause'?'Снимем профиль MSP_Engineer и персональную привязку Manager. Учётная запись останется. Иные права и действующие сеансы проверяются отдельно.':
     'Manager и Indexer получат одинаковый список групп. Инженер сможет менять их конфигурацию, перезапускать и обновлять агентов.'}</p>
    ${clients.length?`<p>Итоговый список · <b>${esc(clients.join(', '))}</b></p>`:''}`;
  $('#dialog').showModal(); if($('#group')) $('#group').focus();
}
function newClient(){ review('group','',[]) }
$('#decision').onsubmit=async e=>{
  e.preventDefault(); if(busy||!pending)return;
  const p=pending, group=p.action==='group', btn=$('#confirm'), original=btn.textContent;
  if(group)p.name=$('#group').value.trim();
  if(p.action==='create')p.password=$('#password').value;
  busy=true;btn.disabled=true;btn.textContent='Сохранение…';$('#back').disabled=true;
  try{
    const result=await api('apply',p);
    if(group&&tab==='people'){
      const oldNames=data.clients.map(c=>c.name);
      if(data.revision!==p.revision||JSON.stringify(data.engineers)!==JSON.stringify(result.engineers)
        ||oldNames.some(n=>!result.clients.some(c=>c.name===n))){
          dirty=false;data=result;render();notice('Группа создана. Назначения изменились, проверьте их ещё раз.',true);
      }else{
        data=result;assigned.add(p.name);filter='all';$('#search').value='';checks();update();
        notice('Группа создана и выбрана. Сохраните назначение инженера.');
      }
    }else{
      data=result;selected=p.name;leftQuery='';render();
      notice(group?'Группа создана.':p.action==='pause'?'Профиль MSP отозван.':'Назначения сохранены и сверены с обоими API.');
    }
    $('#dialog').close();
  } catch(err){ $('#modalerror').textContent=err.message; }
  finally{ delete p.password;busy=false;btn.disabled=false;btn.textContent=original;$('#back').disabled=false; }
};
$('#back').onclick=()=>$('#dialog').close();
$('#dialog').oncancel=e=>{if(busy)e.preventDefault()};
$('#dialog').onclose=()=>{pending=null};
$('#app').addEventListener('click',e=>{
  const b=e.target.closest('button');if(!b)return;
  const d=b.dataset;
  if(d.tab||d.open||d.engineer){
    if(!canLeave())return;
    if(d.tab||d.engineer){tab=d.tab||'people';leftQuery=''}
    selected=d.open||d.engineer||'';notice();render();
    if(window.innerWidth<760&&d.open)$('#detail').scrollIntoView();
  }
});
$('#add').onclick=()=>{
  if(tab==='clients')return newClient();
  if(canLeave()){selected='+';leftQuery='';notice();render();$('#name').focus()}
};
async function start(password){
  if(busy)return;
  busy=true;$('#reload').disabled=true;$('#login button').disabled=true;$('#loginerror').textContent='';
  try{
    data=await api(password?'login':'state',password?{password,username:$('#login').elements.username.value.trim()}:{});
    if(data.username)tab='incidents';else if(password)tab='people';
    if(data.session){token=data.session;sessionStorage.setItem('msp',token);delete data.session;}
    $('#login').reset();$('#auth').hidden=true;$('#app').hidden=false;notice();render();
  }catch(e){if($('#app').hidden)$('#loginerror').textContent=e.message;else notice(e.message,true)}
  finally{busy=false;$('#reload').disabled=false;$('#login button').disabled=false}
}
$('#reload').onclick=()=>{if(canLeave()){if(tab==='incidents')loadQueue($('#ic')?.value,Number($('#ih')?.value)||24);else start()}};
$('#login').onsubmit=e=>{e.preventDefault();start(e.target.elements.password.value)};
$('#logout').onclick=async()=>{if(!canLeave())return;try{await api('logout')}finally{exit()}};
window.onbeforeunload=e=>{if(dirty){e.preventDefault();e.returnValue=true}};
if(token)start();


async function loadQueue(client='',hours=24){
  if(busy && !data)return;
  const sid=token;
  $('#content').innerHTML='<p class="empty">Проверяем события и уязвимости…</p>';
  $('#reload').disabled=true;notice();
  try{
    const response=await api('incidents',{client,hours});
    if(sid!==token||tab!=='incidents')return;
    if(response.username!=='admin')data=response;
    showQueue(response);
  }catch(e){if(sid===token&&tab==='incidents'){$('#content').replaceChildren();notice(e.message,true)}}
  finally{$('#reload').disabled=false}
}
function showQueue(q){
  const opts=(a,b,v)=>'<option value="'+esc(a)+'" '+(a===v?'selected':'')+'>'+esc(b)+'</option>';
  $('#status').textContent='Обновлено в '+new Date().toLocaleTimeString('ru-RU');
  $('#content').innerHTML=`<div class="queue"><div class="qfilters">
    <label>Клиент<select id="ic">${opts('','Все доступные',q.client)+q.scope.map(x=>opts(x,x,q.client)).join('')}</select></label>
    <label>Период событий<select id="ih">${[[1,'Последний час'],[24,'За сутки'],[168,'За неделю']].map(([a,b])=>opts(a,b,q.hours)).join('')}</select></label>
    <label>Приоритет<select id="ip"><option value="">Все</option><option value="1">Срочно</option><option value="0">Проверить</option></select></label>
    <label>Поиск<input id="iq" type="search" placeholder="Устройство, правило, CVE"></label></div>
    <p class="qnote">Уязвимости показаны по последней инвентаризации. Повторы на одном устройстве объединены.</p>
    ${q.limited?'<p class="error">Выборка ограничена 1000 записями на источник. Уточните клиента или период.</p>':''}
    <div id="qrows"></div></div>`;
  const change=()=>loadQueue($('#ic').value,Number($('#ih').value));
  $('#ic').onchange=change;$('#ih').onchange=change;
  let limit=40;
  function draw(){
    const filter=$('#ip').value,word=$('#iq').value.trim().toLowerCase();
    const rows=q.items.filter(r=>(!filter||Number(filter)===Number(r.urgent))&&
      [r.title,r.host,r.client,r.detail].join(' ').toLowerCase().includes(word));
    const n=rows.filter(r=>r.urgent).length;
    $('#qrows').innerHTML=`<div class="qstats"><strong>Срочно · ${n}</strong> Проверить · ${rows.length-n}</div>`+
      (rows.slice(0,limit).map((r,i)=>`<details class="incident" ${i===0?'open':''}>
      <summary><b class="${r.urgent?'red':'amber'}">${r.urgent?'Срочно':'Проверить'}</b>
      <span><strong>${esc(r.title)}</strong><small>${esc(r.kind)}${r.count>1?' · записей '+r.count:''}</small></span>
      <span>${esc(r.client)}<small>${esc(r.host)}</small></span>
      <time>${r.time?esc(new Date(r.time).toLocaleString('ru-RU',{dateStyle:'short',timeStyle:'short'})):'Текущее состояние'}</time></summary>
      <div><strong>Что делать</strong><p>${esc(r.advice)}</p><small>Источник · ${esc(r.detail)}</small></div></details>`).join('')||
      '<p class="empty">'+(!q.scope.length?'Нет доступных клиентских групп.':q.items.length?'Нет совпадений.':'Важных записей не найдено. Проверьте, что агенты передают данные в Wazuh.')+'</p>')+
      (rows.length>limit?'<button id="qmore" class="quiet">Показать ещё</button>':'');
    if($('#qmore'))$('#qmore').onclick=()=>{limit+=40;draw()};
  }
  $('#ip').onchange=draw;$('#iq').oninput=draw;draw();
}

