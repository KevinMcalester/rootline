'use strict';
// The search language of rootline.py --search for the records in this page. test_ui.cjs compares both.
function searcher(events,hits){
 const alias={cmd:['commandline','scriptblocktext','payload'],path:['image'],parent:['parentimage'],parentcmd:['parentcommandline'],
  src:['sourceip','clientaddress','address'],dst:['destinationip'],ip:['sourceip','destinationip','clientaddress','address'],port:['destinationport'],
  file:['targetfilename','imageloaded'],reg:['targetobject'],value:['details'],target:['targetimage'],account:['user','targetusername','targetuser','accountname'],
  hash:['hashes','hash'],domain:['queryname'],script:['scriptblocktext','payload'],service:['servicename'],task:['taskname'],pipe:['pipename'],
  share:['sharename'],pid:['processid'],agent:['useragent']};
 const last=p=>p.split(/[\\/]/).at(-1);
 const site=q=>{const p=q.toLowerCase().replace(/\.+$/,'').split('.');
  const keep=p.length>2&&p.at(-1).length===2&&['co','com','net','org','gov','ac','edu'].includes(p.at(-2))?3:2;return p.slice(-keep).join('.')};
 const leads=new Map(),starts=new Map();
 for(const h of hits)for(const n of h.evidence){if(!leads.has(n))leads.set(n,[]);leads.get(n).push(h)}
 for(const e of events)if(e[3]==='Start'&&e[8]&&!starts.has(e[2]+'\n'+e[8]))starts.set(e[2]+'\n'+e[8],e);
 const from=k=>e=>[...new Set((leads.get(e[0])||[]).map(h=>String(h[k]??'')).filter(Boolean))].sort();
 const own={name:e=>[last(e[5].image||'')],host:e=>[e[2]],kind:e=>[e[3]],id:e=>[String(e[6])],n:e=>[String(e[0])],time:e=>[e[1]],log:e=>[e[10]||''],
  parentname:e=>[last(e[5].parentimage||(e[3]==='Start'&&starts.get(e[2]+'\n'+e[9])?.[5].image)||'')],
  folder:e=>{const p=e[5].image||'';return [p.slice(0,p.length-last(p).length).replace(/[\\/]+$/,'')]},
  ext:e=>{const f=last(e[5].targetfilename||''),i=f.lastIndexOf('.');return [i<0?'':f.slice(i+1)]},
  hour:e=>[String(Number(e[1].slice(11,13)))],day:e=>[['sun','mon','tue','wed','thu','fri','sat'][new Date(e[1]).getUTCDay()]],date:e=>[e[1].slice(0,10)],
  site:e=>[e[5].queryname?site(e[5].queryname):''],length:e=>[String([...(e[5].commandline||e[5].scriptblocktext||'')].length)],
  rule:from('rule'),level:from('level'),story:from('story')};
 const names=new Set(events.flatMap(e=>Object.keys(e[5])));
 const values=(e,k)=>(own[k]?own[k](e):alias[k]?alias[k].map(a=>e[5][a]):[e[5][k]]).filter(v=>v!==undefined&&v!=='').map(String);
 const fail=text=>{throw new Error(text)};
 const wild=(text,whole)=>{const s=[...text].map(c=>c==='*'?'.*':c==='?'?'.':c.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')).join('');return new RegExp(whole?'^(?:'+s+')$':s,'is')};
 const v4=t=>{const p=/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(t);return p&&p.slice(1).every(x=>x<256)?p.slice(1).reduce((a,x)=>a*256+Number(x),0):null};
 const inside=(ip,net,bits)=>Math.floor(ip/2**(32-bits))===Math.floor(net/2**(32-bits));
 const closed=[['10.0.0.0',8],['172.16.0.0',12],['192.168.0.0',16],['169.254.0.0',16],['192.0.2.0',24],['198.51.100.0',24],['203.0.113.0',24],['198.18.0.0',15],['240.0.0.0',4]].map(([a,b])=>[v4(a),b]);
 function network(text){
  const t=text.toLowerCase();
  if(t==='private')return s=>{const ip=v4(s);return ip===null?/^(f[cd]|fe[89ab])[0-9a-f]{0,2}:/i.test(s):closed.some(([a,b])=>inside(ip,a,b))};
  if(t==='public')return s=>{const ip=v4(s);return ip===null?/^[23][0-9a-f]{3}:/i.test(s)&&!/^2001:0?db8:/i.test(s):![...closed,[v4('127.0.0.0'),8],[0,8],[v4('100.64.0.0'),10]].some(([a,b])=>inside(ip,a,b))};
  const [a,b]=text.split('/'),ip=v4(a),bits=Number(b??32);
  if(ip===null||!(bits>=0&&bits<=32))fail('"'+text+'" is not a network this page can read');
  return s=>{const x=v4(s);return x!==null&&inside(x,ip,bits)};
 }
 const pick=raw=>[...raw.matchAll(/"([^"]*)"|([^,"]+)/g)].map(m=>m[1]||m[2]||'');
 const moment=t=>{const s=t.trim().replace(' ','T');const d=Date.parse(/T/.test(s)?(/(Z|[+-]\d\d:?\d\d)$/.test(s)?s:s+(/T\d\d$/.test(s)?':00':'')+'Z'):s);if(Number.isNaN(d))fail('"'+t+'" is not a time');return d};
 function compare(field,op,raw){
  const name=field.toLowerCase(),list=pick(raw);
  if(!list.length)fail('Nothing to compare '+name+' with');
  if(['after','since','before','until'].includes(name)&&(op===':'||op==='=')){const at=moment(list[0]),later=name==='after'||name==='since';return e=>later?Date.parse(e[1])>=at:Date.parse(e[1])<at}
  if(!own[name]&&!alias[name]&&!names.has(name))fail('No record here has a field "'+name+'"');
  const get=e=>values(e,name);
  if(op==='!='){const inner=compare(field,'=',raw);return e=>!inner(e)}
  if(op==='~'){let x;try{x=new RegExp(raw.replaceAll('"',''),'is')}catch{fail('Cannot read the pattern')}return e=>get(e).some(v=>x.test(v.slice(0,20000)))}
  if(['<','>','<=','>='].includes(op)){
   const number=name==='time'?Date.parse:v=>/^\s*[-+]?(0x[0-9a-f]+|\d+)\s*$/i.test(v)?Number(v):NaN,limit=name==='time'?moment(list[0]):number(list[0]);
   if(Number.isNaN(limit))fail('"'+list[0]+'" is not a number');
   return e=>get(e).some(v=>{const x=number(v);return op==='<'?x<limit:op==='>'?x>limit:op==='<='?x<=limit:x>=limit});
  }
  if(['ip','src','dst','sourceip','destinationip'].includes(name)&&list.some(v=>v.includes('/')||['public','private'].includes(v.toLowerCase()))){const nets=list.map(network);return e=>get(e).some(v=>nets.some(n=>n(v)))}
  if(raw==='*')return e=>get(e).length>0;
  const tests=list.map(v=>wild(v,op==='='||['id','hour','day','level','n','story'].includes(name)));
  return e=>get(e).some(v=>tests.some(t=>t.test(v)));
 }
 const anywhere=text=>{const x=wild(text,false);return e=>x.test(e[3])||x.test(e[2])||x.test(e[8])||Object.values(e[5]).some(v=>x.test(String(v)))};
 function tokens(text){
  const re=/\s*(?:(\()|(\))|(\|)|([A-Za-z_][\w.]*)(!=|>=|<=|[:=~<>])((?:"[^"]*"|[^\s()|"])+)|"([^"]*)"|([^\s()|"]+))/y,out=[];
  text=text.trimEnd();
  while(re.lastIndex<text.length){
   const at=re.lastIndex,m=re.exec(text);
   if(!m)fail('Cannot read the search near: '+text.slice(at,at+30)+'  (is a quote missing?)');
   out.push(m[1]||m[2]||m[3]||(m[4]?[m[4],m[5],m[6]]:m[7]!==undefined?['text',m[7]]:['word',m[8]]));
  }
  return out;
 }
 function build(toks){
  let at=0;
  const word=()=>at<toks.length&&toks[at][0]==='word'&&toks[at].length===2?toks[at][1].toLowerCase():'';
  const either=()=>{const items=[both()];while(word()==='or'){at++;items.push(both())}return e=>items.some(i=>i(e))};
  const both=()=>{const items=[one()];while(at<toks.length&&toks[at]!==')'&&word()!=='or'){if(word()==='and')at++;items.push(one())}return e=>items.every(i=>i(e))};
  const one=()=>{
   if(at>=toks.length)fail('The search ends too early');
   const w=word(),t=toks[at++];
   if(t==='('){const inner=either();if(toks[at]!==')')fail('A closing ) is missing');at++;return inner}
   if(t===')'||w==='or'||w==='and')fail('The search has a misplaced '+(t===')'?t:t[1]));
   if(w==='not'){const inner=one();return e=>!inner(e)}
   if(t.length===3&&t[1]===':'&&/^(\\|\/\/)/.test(t[2]))return anywhere(t.join('').replaceAll('"',''));
   return t.length===2?anywhere(t[1]):compare(...t);
  };
  if(!toks.length||toks.length===1&&word()==='*')return ()=>true;
  const out=either();
  if(at!==toks.length)fail('A ) has no partner');
  return out;
 }
 // Returns {rows} or {rows,names,groups:[{shown,rows}]}.
 return (text,rows=events)=>{
  const parts=[[]];
  for(const t of tokens(text))if(t==='|')parts.push([]);else parts.at(-1).push(t);
  let found=rows.filter(build(parts[0])),groups=null,asked=null;
  for(const part of parts.slice(1)){
   const step=(part[0]?.[1]||'').toLowerCase(),arg=part.slice(1).map(t=>Array.isArray(t)?t[1]:t).join(' ').trim(),n=Number(arg);
   if(step==='count'||step==='rare'||step==='top'){
    if(groups)fail('Count only once');
    asked=arg.toLowerCase().split(/[\s,]+/).filter(Boolean);
    if(!asked.length)fail('Name what to count, for example: | count name');
    for(const k of asked)if(!own[k]&&!alias[k]&&!names.has(k))fail('No record here has a field "'+k+'"');
    const map=new Map();
    for(const e of found){const shown=asked.map(k=>values(e,k)[0]||'');if(!shown.some(Boolean))continue;
     const key=shown.join('\n').toLowerCase();if(!map.has(key))map.set(key,{shown,rows:[]});map.get(key).rows.push(e)}
    groups=[...map.values()].sort((a,b)=>step==='rare'?a.rows.length-b.rows.length:b.rows.length-a.rows.length);
   }else if(['min','max','first'].includes(step)){
    if(!Number.isInteger(n)||n<1)fail(step+' needs a whole number');
    if(step==='first'){if(groups)groups=groups.slice(0,n);else found=found.slice(0,n)}
    else{if(!groups)fail(step+' goes after count or rare');groups=groups.filter(g=>step==='min'?g.rows.length>=n:g.rows.length<=n)}
   }else fail('"'+step+'" works in the command line, not in this page. Here: count, rare, min, max, first');
  }
  return {rows:found,names:asked,groups};
 };
}
if(typeof module!=='undefined')module.exports=searcher;
