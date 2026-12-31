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
console.log('Report contract checks passed');
