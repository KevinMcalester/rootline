'use strict';
const $=id=>document.getElementById(id);
const data=JSON.parse($('data').textContent);
const events=data.rows.sort((a,b)=>a[1]<b[1]?-1:a[1]>b[1]?1:a[0]-b[0]);
const index=new Map(events.map(e=>[e[0],e])), marks=new Set(), branch=new Set(data.branch);
const seed=index.get(data.focus), live=events[0][6]==='procfs';
const hits=data.findings, size=25;
let pos=Math.max(0,hits.findIndex(h=>h.evidence.includes(data.focus))), page=0, filtered=[];
function node(tag,text,cls=''){
 const el=document.createElement(tag);
 el.textContent=String(text).replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g,'?');
 el.className=cls; return el;
}
function put(id,text){$(id).replaceChildren(node('span',text))}
function button(label,fn){const b=node('button',label); b.onclick=fn;return b}
function utc(t){return t.replace('T',' ').replace('+00:00','')}
function jump(n){
 reset(); page=Math.floor(filtered.findIndex(e=>e[0]===n)/size); render();
 const row=$('row'+n); row.open=true;row.scrollIntoView({block:'center'});row.querySelector('summary').focus();
}
function lead(){
 const h=hits[pos], dest=$('lead');
 dest.replaceChildren();
 put('position',hits.length?(pos+1)+' / '+hits.length:'0');
 $('back').disabled=!pos; $('next').disabled=pos+1>=hits.length;
 if(!h){
  dest.append(node('h3',live?'Current process snapshot':'No matching sequence'),
   node('p',live?'Only currently visible parents were collected. Exited processes and earlier file or network activity are unavailable.':'No check matched. That does not show the machine is clean. Verify that the necessary event types were collected before drawing conclusions.'));
  return;
 }
 const first=index.get(h.evidence[0]);
 const tags=node('div','','tags');
 tags.append(node('span',h.level,'level '+h.level),node('span',h.rule+(h.technique?'  ·  '+h.technique:'')+'  ·  '+first[2]+'  ·  '+first[4],'label'));
 dest.append(tags,node('h3',h.title),node('p',h.reason),node('b','Next check'),node('p',h.check));
 const links=node('div','','links');
 for(const n of h.evidence.slice(0,8))links.append(button('#'+n,()=>jump(n)));
 links.append(button(h.total>1?'Show all '+h.total+' records':'Show the record',()=>{reset();$('scope').value='lead';filter()}));
 dest.append(links);
 if($('scope').value==='lead')filter();
}
const ask=searcher(events,hits);
function table(found){
 const dest=$('answer');dest.replaceChildren();
 if(!found.groups)return;
 const box=node('table',''),head=node('tr','');
 for(const k of ['count',...found.names])head.append(node('th',k));
 box.append(head);
 for(const g of found.groups.slice(0,50)){
  const row=node('tr',''),cell=node('td','');
  const b=button(g.rows.length.toLocaleString(),()=>{filtered=g.rows;page=0;render();$('rows').scrollIntoView({block:'start'})});
  b.title='Show these records';cell.append(b);row.append(cell);
  for(const v of g.shown)row.append(node('td',v));
  box.append(row);
 }
 dest.append(box);
 if(found.groups.length>50)dest.append(node('p','50 of '+found.groups.length.toLocaleString()+' shown. Add | min 2 or a filter to narrow it down.'));
 if(!found.groups.length)dest.append(node('p','Nothing to count in these records.'));
}
function filter(){
 const scope=$('scope').value, kind=$('kind').value,q=$('search').value.trim();
 const set=scope==='lead'?new Set(hits[pos]?.evidence||[]):scope==='marks'?marks:scope==='branch'?branch:null;
 const rows=events.filter(e=>(!set||set.has(e[0]))&&(!kind||kind===e[3]));
 put('searchNote','');
 try{
  const found=/^#\d+$/.test(q)?{rows:rows.filter(e=>e[0]===Number(q.slice(1)))}:ask(q,rows);
  filtered=found.rows;table(found);
 }catch(err){put('searchNote',err.message);return}
 page=0;render();
}
function reset(){ $('scope').value='all';$('kind').value='';$('search').value='';filter() }
function render(){
 const list=$('rows');list.replaceChildren();
 put('count',filtered.length.toLocaleString()+' records · '+marks.size+' marked');
 $('save').disabled=marks.size===0;
 for(const e of filtered.slice(page*size,(page+1)*size)){
  const [n,t,host,kind,name,f,id,record,guid,parent]=e;
  const row=node('details','',n===data.focus?'focus':'');row.id='row'+n;
  const s=node('summary',''), text=[f.sourceip,f.destinationip,f.destinationport,f.targetfilename,f.targetobject,f.queryname,f.user].filter(Boolean).join(' · ');
  s.append(node('b',(marks.has(n)?'★ ':'')+'#'+n),node('time',utc(t).slice(0,19)),node('strong',name),node('span',live?'Observed':kind,'pill'),node('span',text||host,'target'));
  const dl=node('dl','');
  const info={host,UTC:utc(t),type:id,record,...f,identity:guid,parent};
  for(const [k,v] of Object.entries(info))if(v)dl.append(node('dt',k),node('dd',v));
  const mark=button(marks.has(n)?'Unmark record':'Mark record',()=>{
   if(marks.has(n))marks.delete(n);else marks.add(n);
   if($('scope').value==='marks')filter();else{render();$('row'+n).open=true}
  });
  row.append(s,dl,mark);list.append(row);
 }
 if(!filtered.length)list.append(node('p','No records in this view. Reset the filters to see the entire capture.'));
 put('page',filtered.length?'Page '+(page+1)+' of '+Math.ceil(filtered.length/size):'0 records');
 $('prevPage').disabled=page===0;$('nextPage').disabled=(page+1)*size>=filtered.length;
}
put('file',data.source+'  /  '+(live?'LIVE SNAPSHOT':'OFFLINE CAPTURE'));
put('title',seed?seed[4]:'Capture review');
put('summary',seed?seed[2]+'  ·  Focus #'+seed[0]+'  ·  '+utc(seed[1])+' UTC':utc(events[0][1])+' — '+utc(events.at(-1)[1])+' UTC');
for(const [v,k] of [[events.length,'Records'],[hits.length,'Leads'],[data.ignored,'Skipped']]){
 const el=node('div','');el.append(node('strong',v.toLocaleString()),node('small',k));$('stats').append(el);
}
if(live)put('pathTitle','Current parent chain');
if(!data.path.length)put('pathTitle',seed?'Focus evidence':'Capture coverage');
for(const n of data.path.length?data.path:seed?[seed[0]]:[]){
 const e=index.get(n);const b=button('#'+n+'   '+e[4],()=>jump(n));b.append(node('small',e[5].processid?'PID '+e[5].processid:e[3]));$('path').append(b);
}
const kinds=new Map();
for(const e of events)kinds.set(e[3],(kinds.get(e[3])||0)+1);
for(const [k,n] of kinds){
 const opt=node('option',k+' · '+n);opt.value=k;$('kind').append(opt);
 if(!seed)$('path').append(button(k+'  ·  '+n,()=>{reset();$('kind').value=k;filter()}));
}
put('limit',live?'Current parent links may reflect reparenting. Start times are approximate.':seed?data.boundary+'. '+(data.excluded.length?'Excluded links: '+data.excluded.map(n=>'#'+n).join(', ')+'. ':'')+'Initial access remains unproven.':'Select a category to filter the timeline.');
if(data.total>events.length)$('notes').append(node('p','Large capture: this report holds '+events.length.toLocaleString()+' of '+data.total.toLocaleString()+' records, chosen around the leads.'));
for(const n of data.notes||[])$('notes').append(node('p',n));
function stories(){
 const groups=new Map();
 hits.forEach((h,i)=>{if(!groups.has(h.story))groups.set(h.story,[]);groups.get(h.story).push([h,i])});
 put('storyCount',groups.size.toLocaleString()+(groups.size>8?' · strongest 8 shown':''));
 if(!groups.size)$('stories').append(node('p','No check matched. That does not show the machine is clean.'));
 for(const [n,rows] of [...groups].slice(0,8)){
  const h=rows[0][0],first=index.get(h.evidence[0]);
  const card=button('',()=>{pos=rows[0][1];lead();$('lead').scrollIntoView({block:'center'})});
  card.className='story';
  const top=node('div','','tags');
  top.append(node('strong','Story '+n),node('span',(h.hosts?.length>1?h.hosts.slice(0,4).join(' > '):first[2])+'  ·  '+utc(h.first).slice(0,19)+' – '+utc(h.last).slice(11,19),'mono'));
  const list=node('ul','');
  for(const [x] of rows.slice(0,6)){const li=node('li','');li.append(node('span',x.level,'level '+x.level),node('span',x.title));list.append(li)}
  if(rows.length>6)list.append(node('li','and '+(rows.length-6)+' more leads'));
  card.append(top,list);$('stories').append(card);
 }
}
function strip(){
 const times=events.map(e=>Date.parse(e[1])),bins=96;
 let from=times[0],to=times[times.length-1];
 // A few far-off records would flatten everything else, so zoom to the busy part plus all leads.
 const led=hits.filter(h=>h.level!=='low').flatMap(h=>[Date.parse(h.first),Date.parse(h.last)]);
 const near=Math.min(times[Math.floor(times.length*.01)],...led),far=Math.max(times[Math.ceil(times.length*.99)-1],...led);
 const zoomed=far>near&&(far-near)<(to-from)*.3;
 if(zoomed){from=near;to=far}
 const all=Array(bins).fill(0),marked=Array(bins).fill(3),rank={high:0,medium:1,low:2};
 const slot=t=>to>from?Math.max(0,Math.min(bins-1,Math.floor((t-from)/(to-from)*bins))):0;
 times.forEach(t=>all[slot(t)]++);
 for(const h of hits)for(const n of h.evidence){const s=slot(Date.parse(index.get(n)[1]));marked[s]=Math.min(marked[s],rank[h.level])}
 const most=Math.log(1+Math.max(...all));
 all.forEach((n,i)=>{
  const level=['high','medium','low',''][marked[i]];
  const bar=button('',()=>{reset();const at=filtered.findIndex(e=>slot(Date.parse(e[1]))>=i);if(at>=0){page=Math.floor(at/size);render();$('rows').scrollIntoView({block:'start'})}});
  bar.className='bin '+level;bar.disabled=!n;
  bar.style.setProperty('--h',(n?8+92*Math.log(1+n)/most:0)+'%');
  bar.title=n+' records'+(level?', '+level+' lead':'')+' · '+utc(new Date(from+(to-from)*i/bins).toISOString()).slice(0,19);
  $('strip').append(bar);
 });
 put('span',utc(new Date(from).toISOString()).slice(0,19)+' – '+utc(new Date(to).toISOString()).slice(0,19)+' UTC');
 put('stripText','Taller means more records. Coloured columns hold a lead. Select a column to go to that time.'+(zoomed?' Records outside this range sit in the first and last column.':''));
}
put('digest','SHA-256  '+data.sha256);
put('note',(data.sensitive?'Sensitive command fields included.':'Command lines omitted.')+' Leads cover the entire capture. The ancestry panel stays on the original focus.');
$('back').onclick=()=>{pos--;lead()};$('next').onclick=()=>{pos++;lead()};
$('prevPage').onclick=()=>{page--;render()};$('nextPage').onclick=()=>{page++;render()};
$('reset').onclick=reset;$('print').onclick=()=>window.print();
$('scope').onchange=$('kind').onchange=filter;
let timer;$('search').oninput=()=>{clearTimeout(timer);timer=setTimeout(filter,150)};
$('save').onclick=()=>{
 const rows=events.filter(e=>marks.has(e[0])).map(([number,time,host,type,image,fields,id,record,identity,parent])=>({number,time,host,type,image,fields,id,record,identity,parent}));
 const link=node('a','');link.href=URL.createObjectURL(new Blob([JSON.stringify({source:data.source,sha256:data.sha256,rows},null,2)],{type:'application/json'}));
 link.download='Rootline-marked.json';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),3000);
};
for(const [label,text] of [['Rarest programs','kind=Start,"Process audit" | rare name,folder'],['Talked to the internet','kind=Connection dst=public | rare name,dst'],
 ['Sites looked up','domain=* | rare site,name'],['Logins','kind:login | count account,src,kind'],['Files written','file=* kind:file | count ext,name'],['Behind high leads','level=high']])
 $('examples').append(button(label,()=>{reset();$('search').value=text;filter()}));
stories();strip();lead();filter();
