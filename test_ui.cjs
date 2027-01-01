// Lightweight DOM contract checks, independent of any installed browser.
const assert=require('node:assert/strict'),fs=require('node:fs');
const html=fs.readFileSync('sample.html','utf8');
const ids=new Map();
class Element {
 constructor(){this.children=[];this.value='';this.style={setProperty(){}};}
 set id(v){ids.set(v,this)}
 append(...items){this.children.push(...items)}
 replaceChildren(...items){this.children=items}
 scrollIntoView(){}
 querySelector(){return this.children[0]}
 focus(){}
}
for(const m of html.matchAll(/ id="([^"]+)"/g))ids.set(m[1],new Element());
ids.get('data').textContent=html.split('id="data">')[1].split('</script>')[0];
global.document={getElementById:id=>ids.get(id),createElement:()=>new Element()};
global.searcher=require('./ui/search.js');
require('./ui/app.js');
const el=id=>ids.get(id);
assert.equal(el('rows').children.length,5);
el('scope').value='lead';el('scope').onchange();assert.equal(el('rows').children.length,2);
el('search').value='#5';el('kind').onchange();assert.equal(el('rows').children.length,1);
el('reset').onclick();assert.equal(el('rows').children.length,5);
el('row4').children.at(-1).onclick();assert.equal(el('save').disabled,false);
el('scope').value='marks';el('scope').onchange();assert.equal(el('rows').children.length,1);
el('path').children[0].onclick();assert.equal(el('row1').open,true);
assert.equal(el('strip').children.length,96);assert.equal(el('stories').children.length,1);
el('stories').children[0].onclick();assert.equal(el('back').disabled,true);
el('reset').onclick();el('search').value='kind=Start | count name';el('kind').onchange();
assert.equal(el('answer').children[0].children.length,4);assert.equal(el('rows').children.length,3);
el('answer').children[0].children[1].children[0].children[0].onclick();assert.equal(el('rows').children.length,1);
el('search').value='nmae=x';el('kind').onchange();assert.match(el('searchNote').children[0].textContent,/nmae/);assert.equal(el('rows').children.length,1);
el('reset').onclick();assert.equal(el('answer').children.length,0);
// The page and the command line must give the same answers. agree.json is written by test_search.py.
if(process.argv[2]){
 const t=JSON.parse(fs.readFileSync(process.argv[2],'utf8')),ask=global.searcher(t.rows,t.hits);
 for(const [q,want] of t.questions){
  let got;
  try{const r=ask(q);got=r.groups?r.groups.map(g=>[g.shown.join('|').toLowerCase(),g.rows.length]).sort():r.rows.map(e=>e[0]).sort((a,b)=>a-b)}catch{got='refused'}
  assert.deepEqual(got,want,q);
 }
 console.log(t.questions.length+' searches agree');
}
console.log('Report contract checks passed');
