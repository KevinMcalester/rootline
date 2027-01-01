# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Search language: filters first, then steps after a | that count, rank or widen the result.

    name=powershell.exe cmd:http not user:svc
    kind="Login accepted" ip=public | count user,src | min 3
"""
import csv, difflib, io, ipaddress, re
from collections import defaultdict
from datetime import datetime, timedelta, timezone

ALIAS={'cmd':('commandline','scriptblocktext','payload'),'path':('image',),'parent':('parentimage',),'parentcmd':('parentcommandline',),
       'src':('sourceip','clientaddress','address'),'dst':('destinationip',),'ip':('sourceip','destinationip','clientaddress','address'),
       'port':('destinationport',),'file':('targetfilename','imageloaded'),'reg':('targetobject',),'value':('details',),
       'target':('targetimage',),'account':('user','targetusername','targetuser','accountname'),'hash':('hashes','hash'),
       'domain':('queryname',),'script':('scriptblocktext','payload'),'service':('servicename',),'task':('taskname',),
       'pipe':('pipename',),'share':('sharename',),'pid':('processid',),'agent':('useragent',)}
OWN={'name':'program file name','parentname':'parent program file name','folder':'folder of the program','ext':'ending of the written file',
     'kind':'record type','host':'machine','id':'Windows event number','n':'Rootline record number','time':'UTC time','hour':'hour of day 0-23',
     'day':'mon to sun','date':'calendar day','site':'last parts of a looked-up name','log':'log it came from','length':'characters in the command',
     'rule':'lead number such as RL12','level':'level of a lead on this record','story':'story number','new':'what is new compared with --known logs'}
SPAN=re.compile(r'^(\d+)([smhd])$')
DAYS=('mon','tue','wed','thu','fri','sat','sun')

def last(path):
    return re.split(r'[\\/]',path)[-1]

def site(name):
    """example.co.uk from a.b.example.co.uk. A short rule of thumb, not the full public suffix list."""
    parts=name.lower().rstrip('.').split('.')
    keep=3 if len(parts)>2 and len(parts[-1])==2 and parts[-2] in ('co','com','net','org','gov','ac','edu') else 2
    return '.'.join(parts[-keep:])

def span(text):
    m=SPAN.match(text.lower())
    if not m:
        raise ValueError(f'"{text}" is not a length of time. Use 30s, 5m, 2h or 1d')
    return timedelta(seconds=int(m[1])*{'s':1,'m':60,'h':3600,'d':86400}[m[2]])

def moment(text):
    """A point in time, UTC unless it says otherwise. A date alone means its first second."""
    try:
        t=datetime.fromisoformat(text.strip().replace('Z','+00:00'))
    except ValueError:
        raise ValueError(f'"{text}" is not a time. Use 2026-10-01 or 2026-10-01T14:30')
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)

class Table:
    """Rows of a counting step. Each row keeps the records behind it."""
    def __init__(self,columns,rows):
        self.columns,self.rows=columns,rows          # rows: (values, records, number)

class Case:
    """Loaded records plus what is needed to answer questions about them."""
    def __init__(self,events,findings=(),zone=None,new=None):
        self.new=new or {}
        self.events=events
        self.zone=zone or timezone.utc
        self.names={k for e in events.values() for k in e['fields']}
        self.leads=defaultdict(list)
        self.starts={}
        for e in events.values():
            if e['kind']=='Start' and e.get('guid'):
                self.starts.setdefault((e['host'],e['guid']),e)
        for h in findings:
            for n in h['evidence']:
                self.leads[n].append(h)
    def local(self,e):
        return datetime.fromisoformat(e['time']).astimezone(self.zone)
    def known(self,name):
        name=name.lower()
        if name in OWN or name in ALIAS or name in self.names:
            return name
        near=difflib.get_close_matches(name,[*OWN,*ALIAS,*self.names],3,.75)
        raise ValueError(f'No record has a field "{name}".'+(' Did you mean '+', '.join(near)+'?' if near else '')+
                         ' Put text with : = < > ~ in quotes to search for it as it is.')
    def values(self,e,name):
        f=e['fields']
        if name in ALIAS:
            return [str(f[k]) for k in ALIAS[name] if f.get(k)]
        if name not in OWN:
            return [str(f[name])] if f.get(name) not in (None,'') else []
        if name=='name':
            v=last(f.get('image',''))
        elif name=='parentname':
            # Not every log names the parent, but its own start may be in the case.
            above=self.starts.get((e['host'],e.get('parent'))) if not f.get('parentimage') and e['kind']=='Start' else None
            v=last(f.get('parentimage') or (above['fields'].get('image','') if above else ''))
        elif name=='folder':
            v=f.get('image','')
            v=v[:len(v)-len(last(v))].rstrip('\\/')
        elif name=='ext':
            v=last(f.get('targetfilename',''))
            v=v.rsplit('.',1)[1] if '.' in v else ''
        elif name=='site':
            v=site(f.get('queryname',''))
        elif name=='length':
            v=str(len(f.get('commandline') or f.get('scriptblocktext') or ''))
        elif name=='log':
            v=e['channel']
        elif name=='n':
            v=str(e['event'])
        elif name in ('hour','day','date'):
            t=self.local(e)
            v=str(t.hour) if name=='hour' else DAYS[t.weekday()] if name=='day' else t.date().isoformat()
        elif name=='new':
            return self.new.get(e['event'],[])
        elif name in ('rule','level','story'):
            return sorted({str(h[name]) for h in self.leads.get(e['event'],()) if name in h})
        else:
            v=str(e[name])
        return [v] if v else []
    def value(self,e,name):
        return (self.values(e,name) or [''])[0]

TOKEN=re.compile(r'\s*(?:(\()|(\))|(\|)|([A-Za-z_][\w.]*)(!=|>=|<=|[:=~<>])((?:"[^"]*"|[^\s()|"])+)|"([^"]*)"|([^\s()|"]+))')
def tokens(text):
    out=[]
    at=0
    text=text.rstrip()
    while at<len(text):
        m=TOKEN.match(text,at)
        if not m:
            raise ValueError('Cannot read the search near: '+text[at:at+30]+'  (is a quote missing?)')
        out.append('(' if m[1] else ')' if m[2] else '|' if m[3] else (m[4],m[5],m[6]) if m[4] else ('text',m[7]) if m[7] is not None else ('word',m[8]))
        at=m.end()
    return out

def pick(raw):
    """a,b,"c d" as separate values."""
    return [a or b for a,b in re.findall(r'"([^"]*)"|([^,"]+)',raw)]

def wild(text,whole):
    s=''.join('.*' if c=='*' else '.' if c=='?' else re.escape(c) for c in text)
    x=re.compile(s,re.I|re.S)
    return x.fullmatch if whole else x.search

def compare(case,name,op,raw):
    name=name.lower()
    values=pick(raw)
    if not values:
        raise ValueError(f'Nothing to compare {name} with')
    if name in ('after','before','since','until') and op in ':=':
        limit=moment(values[0]).astimezone(timezone.utc).isoformat()
        return (lambda e:e['time']>=limit) if name in ('after','since') else lambda e:e['time']<limit
    name=case.known(name)
    get=lambda e:case.values(e,name)
    if op=='!=':
        inner=compare(case,name,'=',raw)
        return lambda e:not inner(e)
    if op=='~':
        try:
            x=re.compile(raw.replace('"',''),re.I|re.S)
        except re.error as err:
            raise ValueError(f'Cannot read the pattern: {err}')
        return lambda e:any(x.search(v[:20000]) for v in get(e))
    if op in ('<','>','<=','>='):
        if name=='time':
            limit=moment(values[0])
            number=lambda v:datetime.fromisoformat(v)
        else:
            try:
                limit=int(values[0],0)
            except ValueError:
                raise ValueError(f'"{values[0]}" is not a number')
            number=lambda v:int(v,0)
        def test(e):
            for v in get(e):
                try:
                    x=number(v)
                except ValueError:
                    continue
                if x<limit if op=='<' else x>limit if op=='>' else x<=limit if op=='<=' else x>=limit:
                    return True
            return False
        return test
    if name in ('ip','src','dst','sourceip','destinationip') and any('/' in v or v.lower() in ('public','private') for v in values):
        nets=[v.lower() if v.lower() in ('public','private') else ipaddress.ip_network(v,strict=False) for v in values]
        def inside(e):
            for v in get(e):
                try:
                    ip=ipaddress.ip_address(v)
                except ValueError:
                    continue
                for n in nets:
                    if n=='public' and ip.is_global or n=='private' and ip.is_private and not ip.is_loopback and not ip.is_unspecified:
                        return True
                    if not isinstance(n,str) and ip.version==n.version and ip in n:
                        return True
            return False
        return inside
    if raw=='*':
        return lambda e:bool(get(e))
    tests=[wild(v,op=='=' or name in ('id','hour','day','level','n','story')) for v in values]
    return lambda e:any(t(v) for v in get(e) for t in tests)

def anywhere(text):
    x=wild(text,False)
    return lambda e:bool(x(e['kind']) or x(e['host']) or x(e['guid']) or any(x(str(v)) for v in e['fields'].values()))

def build(case,toks):
    """and binds tighter than or. Words next to each other mean and."""
    at=0
    def word():
        return toks[at][1].lower() if at<len(toks) and toks[at][0]=='word' else ''
    def either():
        nonlocal at
        items=[both()]
        while word()=='or':
            at+=1
            items.append(both())
        return items[0] if len(items)==1 else lambda e:any(i(e) for i in items)
    def both():
        nonlocal at
        items=[one()]
        while at<len(toks) and toks[at]!=')' and word()!='or':
            if word()=='and':
                at+=1
            items.append(one())
        return items[0] if len(items)==1 else lambda e:all(i(e) for i in items)
    def one():
        nonlocal at
        if at>=len(toks):
            raise ValueError('The search ends too early')
        t=toks[at]
        at+=1
        if t=='(':
            inner=either()
            if at>=len(toks) or toks[at]!=')':
                raise ValueError('A closing ) is missing')
            at+=1
            return inner
        if t==')' or t[0]=='word' and t[1].lower() in ('or','and'):
            raise ValueError('The search has a misplaced '+(t if t==')' else t[1]))
        if t[0]=='word' and t[1].lower()=='not':
            inner=one()
            return lambda e:not inner(e)
        if len(t)==3 and t[1]==':' and t[2].startswith(('\\','//')):
            # C:\Windows and http://... are text, not a field called c or http.
            return anywhere(''.join(t).replace('"',''))
        return anywhere(t[1]) if len(t)==2 else compare(case,*t)
    if not toks or toks==[('word','*')]:
        return lambda e:True
    out=either()
    if at!=len(toks):
        raise ValueError('A ) has no partner')
    return out

STEPS={'count':'FIELDS    group and count, most first','rare':'FIELDS     group and count, fewest first','distinct':'FIELD by FIELD   how many different values each one has',
       'min':'N           keep groups with at least N','max':'N           keep groups with at most N','first':'N         keep the first N','last':'N          keep the last N',
       'show':'FIELDS     print only these fields','around':'5m       add everything on the same machine within that time','tree':'           add the parents and children of each process',
       'per':'1h          count over time','gaps':'30m        quiet stretches longer than that','sort':'FIELD      order records by a field'}

def group(case,rows,names,least=False):
    """Count by several fields. Records without any of them are left out."""
    found={}
    for e in rows:
        shown=[case.value(e,n) for n in names]
        if any(shown):
            key=tuple(v.casefold() for v in shown)
            found.setdefault(key,(shown,[]))[1].append(e)
    out=[(shown,es,len(es)) for shown,es in found.values()]
    out.sort(key=lambda r:(r[2] if least else -r[2],[v.casefold() for v in r[0]]))
    return Table(names,out)

def family(case,rows):
    """Add recorded ancestors and descendants of each process, on the same machine."""
    starts,children,own=defaultdict(list),defaultdict(list),defaultdict(list)
    for e in case.events.values():
        if e['guid'] and not e['guid'].startswith('auth:'):
            own[e['host'],e['guid']].append(e)
        if e['kind'] in ('Start','Process audit'):
            starts[e['host'],e['guid']].append(e)
            if e['parent']:
                children[e['host'],e['parent']].append((e['host'],e['guid']))
    keep={e['event']:e for e in rows}
    first={(e['host'],e['guid']) for e in rows if e['guid'] and not e['guid'].startswith('auth:')}
    down,pending=set(),list(first)
    while pending:
        key=pending.pop()
        if key not in down:
            down.add(key)
            keep.update((e['event'],e) for e in own[key])
            pending+=children[key]
    up,pending=set(),list(first)
    while pending:
        key=pending.pop()
        if key not in up:
            up.add(key)
            for e in starts[key]:
                keep[e['event']]=e
                if e['parent']:
                    pending.append((e['host'],e['parent']))
    return sorted(keep.values(),key=lambda e:(e['time'],e['event']))

def nearby(case,rows,width):
    want=defaultdict(list)
    for e in rows:
        t=datetime.fromisoformat(e['time'])
        want[e['host']].append((t-width,t+width))
    merged={}
    for host,parts in want.items():
        parts.sort()
        out=[list(parts[0])]
        for a,b in parts[1:]:
            if a<=out[-1][1]:
                out[-1][1]=max(out[-1][1],b)
            else:
                out.append([a,b])
        merged[host]=[(a.astimezone(timezone.utc).isoformat(),b.astimezone(timezone.utc).isoformat()) for a,b in out]
    import bisect
    keep=[]
    for e in case.events.values():
        parts=merged.get(e['host'])
        if parts:
            i=bisect.bisect_right(parts,(e['time'],'~'))-1
            if i>=0 and e['time']<=parts[i][1]:
                keep.append(e)
    return sorted(keep,key=lambda e:(e['time'],e['event']))

def quiet(rows,width):
    """Stretches without any record, per machine and log."""
    groups=defaultdict(list)
    for e in rows:
        groups[e['host'],e['channel']].append(e)
    out=[]
    for (host,log),es in groups.items():
        es.sort(key=lambda e:e['time'])
        for a,b in zip(es,es[1:]):
            long=datetime.fromisoformat(b['time'])-datetime.fromisoformat(a['time'])
            if long>=width:
                out.append(([host,log,a['time'][:19],b['time'][:19],str(long).split('.')[0]],[a,b],int(long.total_seconds())))
    out.sort(key=lambda r:-r[2])
    return Table(['host','log','last record','next record','quiet for'],out)

def run(case,text,rows=None):
    """Returns a list of records or a Table, and the fields chosen with show."""
    toks=tokens(text)
    parts=[[]]
    for t in toks:
        if t=='|':
            parts.append([])
        else:
            parts[-1].append(t)
    keep=build(case,parts[0])
    found=[e for e in (case.events.values() if rows is None else rows) if keep(e)]
    shown=None
    for step in parts[1:]:
        if not step or step[0][0]!='word':
            raise ValueError('After | write one of: '+', '.join(STEPS))
        verb=step[0][1].lower()
        words=[t[1] if t[0] in ('word','text') and len(t)==2 else ''.join(t) for t in step[1:]]
        rest=[w for w in re.split(r'[,\s]+',' '.join(words)) if w and w.lower()!='by']
        if verb=='top':
            verb='count'
        if verb not in STEPS:
            raise ValueError(f'"{verb}" is not a step. Use one of: '+', '.join(STEPS))
        table=isinstance(found,Table)
        if verb in ('min','max','first','last'):
            if len(rest)!=1 or not rest[0].isdigit():
                raise ValueError(f'{verb} needs one number')
            n=int(rest[0])
            if verb in ('min','max'):
                if not table:
                    raise ValueError(f'{verb} works after count, rare, distinct, per or gaps')
                found.rows=[r for r in found.rows if (r[2]>=n if verb=='min' else r[2]<=n)]
            else:
                cut=slice(0,n) if verb=='first' else slice(-n,None) if n else slice(0,0)
                if table:
                    found.rows=found.rows[cut]
                else:
                    found=found[cut]
            continue
        if table:
            raise ValueError(f'{verb} needs records. Put it before the counting step')
        if verb in ('count','rare','show','sort','distinct'):
            if not rest:
                raise ValueError(f'{verb} needs at least one field')
            rest=[case.known(r) for r in rest]
        if verb in ('count','rare'):
            found=group(case,found,rest,verb=='rare')
        elif verb=='distinct':
            if len(rest)!=2:
                raise ValueError('Use: distinct FIELD by FIELD')
            seen=group(case,found,[rest[1]])
            found=Table([rest[1],'example values'],sorted(((r[0]+[', '.join(sorted(v)[:5])],r[1],len(v)) for r in seen.rows
                        for v in [{x for e in r[1] for x in case.values(e,rest[0])[:1]}]),key=lambda r:-r[2]))
        elif verb=='show':
            shown=rest
        elif verb=='sort':
            def order(e):
                v=case.value(e,rest[0])
                return (0,int(v),'') if v.isdigit() else (1,0,v.casefold())
            found.sort(key=order)
        elif verb=='tree':
            found=family(case,found)
        else:
            if len(rest)!=1:
                raise ValueError(f'{verb} needs a length of time such as 30m')
            width=span(rest[0])
            if not width:
                raise ValueError('The length of time must be above zero')
            if verb=='around':
                found=nearby(case,found,width)
            elif verb=='gaps':
                found=quiet(found,width)
            else:
                bins=defaultdict(list)
                size=int(width.total_seconds())
                for e in found:
                    bins[int(datetime.fromisoformat(e['time']).timestamp())//size*size].append(e)
                found=Table(['from (UTC)'],[([datetime.fromtimestamp(t,timezone.utc).isoformat()[:19]],es,len(es)) for t,es in sorted(bins.items())])
    return found,shown

CONTROL=re.compile(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]')
def plain(v,width=None):
    v=CONTROL.sub('?',str(v))
    return v if not width or len(v)<=width else v[:width-1]+'…'

def lines(result,shown,case,describe,limit=40):
    """Text for a terminal."""
    if isinstance(result,Table):
        if not result.rows:
            return ['Nothing matched.']
        rows=result.rows[:limit]
        cells=[[str(n),*(plain(v,70) for v in shown_),'#'+str(es[0]['event']) if es else ''] for shown_,es,n in rows]
        heads=['count',*result.columns,'example']
        if result.columns[-1]=='quiet for':
            heads[0]='seconds'
        wide=[max(len(heads[i]),*(len(c[i]) for c in cells)) for i in range(len(heads))]
        out=['  '.join(h.ljust(w) for h,w in zip(heads,wide)).rstrip()]
        out+=['  '.join(c.rjust(w) if i==0 else c.ljust(w) for i,(c,w) in enumerate(zip(r,wide))).rstrip() for r in cells]
        if len(result.rows)>limit:
            out.append(f'{len(result.rows)-limit} more rows. Add | first {limit*5}, or write all of them with --csv.')
        return out
    out=[f"{len(result)} {'record' if len(result)==1 else 'records'}"]
    for e in result[:limit]:
        out.append(f"#{e['event']}  {e['time'][:19]}  "+'  '.join(f'{k}={plain(case.value(e,k),300)}' for k in shown if case.value(e,k)) if shown else plain(describe(e)))
    if len(result)>limit:
        out.append(f'{len(result)-limit} more records. Narrow the search, or write all of them with --csv.')
    return out

FIELDS=['n','time','host','kind','id','name','path','parent','account','src','dst','port','file','reg','domain','service','task','rule','level']
def table(result,shown,case,commands=False):
    """Column names and rows for CSV or JSON."""
    if isinstance(result,Table):
        return ['count',*result.columns,'first','last','records'],[[n,*v,min(e['time'] for e in es) if es else '',max(e['time'] for e in es) if es else '',
                ' '.join(str(e['event']) for e in es[:100])] for v,es,n in result.rows]
    names=shown or FIELDS+(['cmd'] if commands else [])
    if 'n' not in names:
        names=['n','time',*[x for x in names if x!='time']]
    return names,[[' '.join(case.values(e,k)) if k in ('rule','level') else case.value(e,k) for k in names] for e in result]

def to_csv(columns,rows):
    """A spreadsheet must never run text from a log as a formula."""
    out=io.StringIO()
    w=csv.writer(out,lineterminator='\n')
    w.writerow(columns)
    for r in rows:
        w.writerow([("'"+s if s[:1] in '=+-@\t\r' and s and not re.fullmatch(r'-?\d+(?:\.\d+)?',s) else s) for s in (plain(v) for v in r)])
    return out.getvalue()
