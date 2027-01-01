# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run detection rules in the open Sigma format next to the built-in checks.

Needs the python3-yaml package. Rules that use a part of Sigma Rootline does not know are
listed as skipped, never half-applied.
"""
import base64, ipaddress, re
from pathlib import Path

PROC={'Start','Process audit'}
CATEGORY={
 'process_creation':PROC,'network_connection':{'Connection'},'dns_query':{'DNS query'},'file_event':{'File created/overwritten'},
 'file_change':{'File time changed'},'file_delete':{'File deletion'},'registry_set':{'Registry value'},'registry_add':{'Registry object'},
 'registry_event':{'Registry object','Registry value','Registry rename'},'image_load':{'Library loaded'},'process_access':{'Process opened'},
 'create_remote_thread':{'Remote thread'},'driver_load':{'Driver loaded'},'pipe_created':{'Pipe created','Pipe connected'},
 'wmi_event':{'WMI filter','WMI consumer','WMI binding'},'create_stream_hash':{'File stream'},'ps_script':{'Script text'},
 'ps_module':{'Script command'},'ps_classic_start':{'Script engine started'},'webserver':{'Web request'},
 'process_tampering':{'Process changed'},'raw_access_thread':{'Raw disk read'}}
SERVICE={'security':('security','eventlog'),'system':('system','eventlog'),'powershell':('powershell',),'sysmon':('sysmon',),
         'windefend':('windefend',),'taskscheduler':('taskscheduler',),'bits-client':('bits',),'wmi':('wmi',),
         'terminalservices-localsessionmanager':('rdp',),'applocker':('applocker',),'firewall-as':('firewall',),
         'codeintegrity-operational':('codeintegrity',),'dns-client':('dns-client',),'printservice-admin':('printservice',),
         'printservice-operational':('printservice',),'driver-framework':('usb',)}
LEVEL={'critical':'high','high':'high','medium':'medium','low':'low','informational':'low'}

class Unsupported(ValueError):
    pass

def glob(s):
    """Sigma text to a regular expression. * and ? are wildcards unless escaped."""
    out=[]
    i=0
    while i<len(s):
        c=s[i]
        if c=='\\' and i+1<len(s) and s[i+1] in '*?\\':
            # Two backslashes before a wildcard mean one backslash and a live wildcard.
            i+=1
            c=re.escape(s[i])
        else:
            c={'*':'.*','?':'.'}.get(c) or re.escape(c)
        out.append(c)
        i+=1
    return ''.join(out)

# Names used by web server rules, and what they are called here.
WEBNAMES={'cs-method':'method','cs-uri-stem':'page','cs-uri-query':'url','c-uri':'url','c-uri-query':'url','cs-uri':'url','sc-status':'status','c-ip':'sourceip',
          'cs-user-agent':'useragent','c-useragent':'useragent','cs-referer':'referer','cs-username':'user'}
def literal(s):
    """The text itself when it has no live wildcard, else None."""
    out=[]
    i=0
    while i<len(s):
        c=s[i]
        if c=='\\' and i+1<len(s) and s[i+1] in '*?\\':
            i+=1
            c=s[i]
        elif c in '*?':
            return None
        out.append(c)
        i+=1
    return ''.join(out)

LOWER={}
def low(s):
    """Lower case, remembered. The same paths and commands are compared thousands of times."""
    t=LOWER.get(s)
    if t is None:
        if len(LOWER)>20000:
            LOWER.clear()
        t=LOWER[s]=s.lower()
    return t

def words(texts,mod,fold):
    """Test for plain texts. Much faster than one large pattern, which stays for texts with wildcards."""
    plain=[t for t in map(literal,texts) if t is not None]
    live=[t for t in texts if literal(t) is None]
    plain=tuple(dict.fromkeys(t.lower() if fold else t for t in plain))
    if mod=='startswith':
        quick=lambda s:s.startswith(plain)
    elif mod=='endswith':
        quick=lambda s:s.endswith(plain)
    elif mod=='contains':
        quick=lambda s:any(t in s for t in plain)
        if len(plain)==1:
            only=plain[0]
            quick=lambda s:only in s
    else:
        same=frozenset(plain)
        quick=lambda s:s in same
    if not live:
        return (lambda s:quick(low(s))) if fold else quick
    parts=[('' if mod in ('startswith','') else '.*')+glob(t)+('' if mod in ('endswith','') else '.*') for t in live]
    slow=re.compile('|'.join('(?:'+p+')' for p in parts),re.S|(re.I if fold else 0)).fullmatch
    return lambda s:bool(plain) and quick(low(s) if fold else s) or bool(slow(s))

def field(name):
    name=name.lower()
    name=WEBNAMES.get(name,name)
    if name=='eventid':
        return lambda e:str(e['id'])
    if name=='computer':
        return lambda e:e['host']
    if name=='provider_name':
        return lambda e:e.get('provider','')
    if name=='channel':
        raise Unsupported('field '+name)
    return lambda e:e['fields'].get(name)

# Most rules cannot match most records. To skip them quickly, every compiled part knows its 'needs': groups
# of single tests, at least one of each group has to be true. See Index.
class Atom:
    __slots__=('name','get','fn')
    def __init__(self,name,get,fn):
        self.name,self.get,self.fn=name,get,fn

ATOMS={}
def needs(f):
    return getattr(f,'needs',())

def with_needs(f,groups):
    f.needs=[g for g in groups if g]
    return f

def either_needs(parts):
    """Any of these may match, so a group is only certain when every one of them offers one."""
    best=[min(needs(p),key=cost,default=None) for p in parts]
    return [] if not best or None in best else [frozenset().union(*best)]

# Fields whose values come back again and again are the cheapest to look up.
RANK={k:i for i,k in enumerate('eventid provider_name image originalfilename parentimage targetimage sourceimage imageloaded servicename company description product user'.split())}
def cost(group):
    return max(RANK.get(a.name,50) for a in group),len(group)

def test(key,value):
    """Compile one 'field|modifier: value' line."""
    f=single(key,value)
    name,*mods=key.split('|') if key else ['']
    if not name or 'fieldref' in mods:
        return f
    name=WEBNAMES.get(name.lower(),name.lower())
    known=repr((name,mods,value))
    atom=ATOMS.get(known)
    if atom is None:
        atom=ATOMS[known]=Atom(name,field(name),f)
    return with_needs(f,[frozenset([atom])])

def single(key,value):
    name,*mods=key.split('|') if key else ['']
    get=field(name) if name else lambda e:'\n'.join(str(v) for v in e['fields'].values())
    values=value if isinstance(value,list) else [value]
    every='all' in mods
    mods=[m for m in mods if m!='all']
    if not name:
        mods=mods or ['contains']
    if any(isinstance(v,(dict,list)) for v in values):
        raise Unsupported('nested value')
    if mods==['exists']:
        want=bool(values[0])
        return lambda e:(get(e) not in (None,''))==want
    if mods==['cidr']:
        nets=[ipaddress.ip_network(v,strict=False) for v in values]
        def inside(e):
            try:
                ip=ipaddress.ip_address(get(e) or '')
            except ValueError:
                return False
            return any(ip.version==n.version and ip in n for n in nets)
        return inside
    if mods and mods[-1] in ('gt','gte','lt','lte'):
        op,limit=mods[-1],int(values[0])
        def compare(e):
            try:
                n=int(get(e) or '',0)
            except ValueError:
                return False
            return {'gt':n>limit,'gte':n>=limit,'lt':n<limit,'lte':n<=limit}[op]
        return compare
    if mods==['fieldref']:
        others=[field(str(v)) for v in values]
        return lambda e:any(get(e) is not None and str(get(e)).lower()==str(o(e)).lower() for o in others)
    if 're' in mods:
        flags=re.S|(re.I if 'i' in mods else 0)|(re.M if 'm' in mods else 0)
        try:
            exprs=[re.compile(str(v),flags) for v in values]
        except re.error:
            raise Unsupported('regular expression')
        joined=all if every else any
        return lambda e:(lambda s:s is not None and joined(x.search(s) for x in exprs))(get(e))
    flags=re.I|re.S
    if 'cased' in mods:
        flags=re.S
        mods.remove('cased')
    texts=['' if v is None else str(v) for v in values]
    empty=any(v is None or v=='' for v in values)
    if 'windash' in mods:
        mods.remove('windash')
        texts=[t for s in texts for t in {s,s.replace('-','/',1),s.replace('/','-',1),s.replace('-','\u2013',1),s.replace('-','\u2014',1)}]
        if every:
            raise Unsupported('windash with all')
    if 'wide' in mods or 'utf16le' in mods:
        raw=[t.encode('utf-16-le') for t in texts]
        mods=[m for m in mods if m not in ('wide','utf16le')]
    else:
        raw=[t.encode() for t in texts]
    if 'base64offset' in mods:
        mods.remove('base64offset')
        texts=[base64.b64encode(b' '*i+b).decode()[(0,2,3)[i]:(None,-3,-2)[(len(b)+i)%3]] for b in raw for i in range(3)]
        flags=re.S
    elif 'base64' in mods:
        mods.remove('base64')
        texts=[base64.b64encode(b).decode() for b in raw]
        flags=re.S
    if len(mods)>1 or mods and mods[0] not in ('contains','startswith','endswith'):
        raise Unsupported('modifier '+'|'.join(mods))
    mod=mods[0] if mods else ''
    texts=[t for t in texts if t or mod=='' and not empty]
    fold=bool(flags&re.I)
    if every:
        tests=[words([t],mod,fold) for t in texts]
        return lambda e:(lambda s:s is not None and all(x(s) for x in tests))(get(e))
    found=words(texts,mod,fold) if texts else None
    def match(e):
        s=get(e)
        if s is None or s=='':
            return empty
        return bool(found and found(str(s)))
    return match

def selection(body):
    if isinstance(body,dict):
        tests=[test(k,v) for k,v in body.items()]
        return with_needs(lambda e:all(t(e) for t in tests),[g for t in tests for g in needs(t)])
    if isinstance(body,list):
        if all(isinstance(x,dict) for x in body):
            many=[selection(x) for x in body]
            return with_needs(lambda e:any(t(e) for t in many),either_needs(many))
        return test('',body)
    raise Unsupported('selection')

def condition(text,parts):
    """Recursive reader for: a and (b or not c), 1 of name*, all of them."""
    if not isinstance(text,str) or '|' in text:
        raise Unsupported('condition')
    tokens=re.findall(r'\(|\)|[^\s()]+',text)
    at=0
    def peek():
        return tokens[at].lower() if at<len(tokens) else ''
    def take():
        nonlocal at
        at+=1
        if at>len(tokens):
            raise Unsupported('condition')
        return tokens[at-1]
    def either():
        items=[both()]
        while peek()=='or':
            take()
            items.append(both())
        return items[0] if len(items)==1 else with_needs(lambda e:any(i(e) for i in items),either_needs(items))
    def both():
        items=[one()]
        while peek()=='and':
            take()
            items.append(one())
        return items[0] if len(items)==1 else with_needs(lambda e:all(i(e) for i in items),[g for i in items for g in needs(i)])
    def one():
        word=take()
        if word.lower()=='not':
            inner=one()
            return lambda e:not inner(e)
        if word=='(':
            inner=either()
            if take()!=')':
                raise Unsupported('condition')
            return inner
        if peek()=='of' and (word.isdigit() or word.lower() in ('all','any')):
            take()
            name=take()
            chosen=[f for k,f in parts.items() if (name=='them' and not k.startswith('_')) or re.fullmatch(glob(name),k)]
            if not chosen:
                raise Unsupported('condition names nothing')
            if word.lower()=='all':
                return with_needs(lambda e:all(f(e) for f in chosen),[g for f in chosen for g in needs(f)])
            need=1 if word.lower()=='any' else int(word)
            return with_needs(lambda e:sum(bool(f(e)) for f in chosen)>=need,either_needs(chosen) if need>0 else [])
        if word not in parts:
            raise Unsupported('condition')
        return parts[word]
    out=either()
    if at!=len(tokens):
        raise Unsupported('condition')
    return out

def compile_rule(doc):
    source=doc.get('logsource') or {}
    detection=dict(doc.get('detection') or {})
    if 'correlation' in doc or not detection:
        raise Unsupported('correlation or empty rule')
    product=(source.get('product') or '').lower()
    category,service=source.get('category'),source.get('service')
    if category=='webserver':
        product='web'
    if product not in ('windows','linux','','web'):
        raise Unsupported('product '+product)
    if category:
        if category not in CATEGORY:
            raise Unsupported('category '+str(category))
        kinds,channels=CATEGORY[category],None
    elif service in SERVICE:
        kinds,channels=None,SERVICE[service]
    else:
        raise Unsupported('source '+str(service))
    text=detection.pop('condition','')
    if detection.pop('timeframe',None):
        raise Unsupported('timeframe')
    parts={k:selection(v) for k,v in detection.items()}
    conditions=[condition(t,parts) for t in (text if isinstance(text,list) else [text])]
    def check(v):
        e=v.e
        if product and e['product']!=product or channels and e['channel'] not in channels:
            return False
        return any(c(e) for c in conditions)
    tags=[t.split('.',1)[1].upper() for t in doc.get('tags') or [] if re.fullmatch(r'attack\.t\d{4}(?:\.\d{3})?',t)]
    known=doc.get('falsepositives') or []
    return dict(id='sigma:'+str(doc.get('id') or doc.get('title',''))[:8],level=LEVEL.get(doc.get('level'),'medium'),
                technique=tags[0] if tags else '',title=str(doc.get('title','Untitled'))[:120],
                why=' '.join(str(doc.get('description','')).split())[:500],
                check='Known harmless causes: '+'; '.join(str(k) for k in known)[:300]+'. ' if known else 'Read the full rule before deciding.',
                kinds=kinds or ALL,test=check,group=min(either_needs(conditions),key=cost,default=None),product=product,channels=channels)

class Index:
    """Finds the few rules that could match a record. The rules themselves still decide."""
    def __init__(self,rules):
        self.rules=rules
        self.tables={}
    def table(self,kind,product,channel):
        always,fields=[],{}
        for i,r in enumerate(self.rules):
            if kind not in r['kinds'] or r.get('product') and r['product']!=product or r.get('channels') and channel not in r['channels']:
                continue
            if not r.get('group'):
                always.append(i)
                continue
            for a in r['group']:
                fields.setdefault(a.name,{}).setdefault(a,[]).append(i)
        return always,[(next(iter(atoms)).get,list(atoms.items()),{}) for atoms in fields.values()]
    def find(self,e):
        key=e['kind'],e['product'],e['channel']
        table=self.tables.get(key)
        if table is None:
            table=self.tables[key]=self.table(*key)
        always,fields=table
        found=set(always)
        for get,atoms,seen in fields:
            value=get(e)
            hit=seen.get(value)
            if hit is None:
                if len(seen)>20000:
                    seen.clear()
                hit=seen[value]=frozenset(i for a,rules in atoms if a.fn(e) for i in rules)
            if hit:
                found|=hit
        return [self.rules[i] for i in sorted(found)]

import evidence
ALL={k for _,kinds in evidence.PROVIDERS.values() for k in kinds.values()}|{'Start'}

def load(path,lowest='medium'):
    """Compile a rule file or folder. Returns rules and a count of skipped ones by reason."""
    try:
        import yaml
    except ImportError:
        raise ValueError('Sigma rules need the YAML package. On Kali or Debian: python3-yaml')
    loader=getattr(yaml,'CSafeLoader',yaml.SafeLoader)
    path=Path(path)
    names=sorted(p for p in path.rglob('*') if p.suffix in ('.yml','.yaml')) if path.is_dir() else [path]
    if not names:
        raise ValueError('No Sigma rules found')
    order=['low','medium','high']
    rules,skipped=[],{}
    for name in names:
        try:
            for doc in yaml.load_all(name.read_text(encoding='utf8'),Loader=loader):
                if not isinstance(doc,dict) or not ('detection' in doc or 'correlation' in doc):
                    continue
                r=compile_rule(doc)
                if order.index(r['level'])>=order.index(lowest):
                    rules.append(r)
        except (Unsupported,yaml.YAMLError,ValueError,TypeError,AttributeError,KeyError,re.error) as err:
            reason=str(err).split('\n')[0][:40] if isinstance(err,Unsupported) else 'could not be read'
            skipped[reason]=skipped.get(reason,0)+1
    return rules,skipped
