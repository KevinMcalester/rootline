# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare a case with logs from a time or machine that is known to be good."""
import re
from rules import RULES, START, base

def normal(text):
    """The same thing on another day or for another user should read the same."""
    s=text.lower()
    s=re.sub(r'\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?','*',s)
    s=re.sub(r's-1-5-21-[\d-]+','*',s)
    s=re.sub(r'([a-z]:\\users|/home)([\\/])[^\\/"]+',r'\1\2*',s)
    s=re.sub(r'\b[0-9a-f]{12,}\b','*',s)
    return re.sub(r'\d+','#',s)

# What is compared, and how a record shows it.
def things(e):
    f,k=e['fields'],e['kind']
    name=normal(base(f.get('image','')))
    if k in START and name:
        yield 'program',normal(f['image'])
        if f.get('parentimage'):
            yield 'parent and child',normal(base(f['parentimage']))+' > '+name
    elif k=='Service installed':
        yield 'service',normal(f.get('servicename','')+'  '+f.get('imagepath',''))
    elif k in ('Task created','Task updated'):
        yield 'task',normal(f.get('taskname',''))
    elif k=='Registry value' and re.search(r'\\currentversion\\(?:policies\\explorer\\)?run(?:once)?\\',f.get('targetobject','').lower()):
        yield 'start-up setting',normal(f['targetobject']+'  '+f.get('details',''))
    elif k=='Connection' and f.get('initiated','').lower()=='true' and name:
        yield 'program and port',name+' '+f.get('destinationport','')
    elif k=='DNS query' and f.get('queryname'):
        from query import site
        yield 'site looked up',site(f['queryname'])
    elif k=='Driver loaded':
        yield 'driver',normal(f.get('imageloaded',''))
    elif k in ('Login accepted','Remote desktop login','Explicit credentials'):
        who=(f.get('targetusername') or f.get('user') or '').lower()
        if who and not who.endswith('$'):
            yield 'account and login type',who+' '+f.get('logontype','')
    elif k=='Sudo command':
        yield 'sudo command',normal(f.get('commandline','').split(' ')[0])
    elif k=='Scheduled command':
        yield 'scheduled command',normal(f.get('commandline',''))

SINGLE={r['id'] for r in RULES}|{'RL01','RL02','RL03'}
def mark(h,events):
    """What a lead is about, for leads that rest on one kind of record."""
    if h['rule'] not in SINGLE and not h['rule'].startswith('sigma:'):
        return None
    f=events[h['evidence'][0]]['fields']
    about=f.get('image') or f.get('servicename') or f.get('taskname') or f.get('targetusername') or f.get('user') or ''
    detail=f.get('commandline') or next((f[k] for k in ('targetobject','targetfilename','targetimage','sharename','scriptblocktext','imagepath') if f.get(k)),'')
    # A lead that names nothing, such as an emptied log, can not be called the same.
    return (h['rule'],normal(about),normal(detail)) if detail or f.get('image') else None

class Known:
    def __init__(self,events,findings):
        self.total=len(events)
        self.things={}
        for e in events.values():
            for what,value in things(e):
                self.things.setdefault(what,set()).add(value)
        self.marks={m for m in (mark(h,events) for h in findings) if m}
        self.worry=sum(h['level']=='high' for h in findings)
    def compare(self,events):
        """New things: {kind of thing: [(value, first record, count)]}, and kinds that could not be compared."""
        found,missing={},set()
        for e in sorted(events.values(),key=lambda e:(e['time'],e['event'])):
            for what,value in things(e):
                if what not in self.things:
                    missing.add(what)
                elif value not in self.things[what]:
                    row=found.setdefault(what,{}).setdefault(value,[e['event'],0])
                    row[1]+=1
        return {k:[(v,n,c) for v,(n,c) in rows.items()] for k,rows in found.items()},sorted(missing)
    def split(self,events,findings):
        """Leads to keep, and weaker ones that the good logs show as well. High leads always stay."""
        keep,usual=[],[]
        for h in findings:
            (usual if h['level']!='high' and mark(h,events) in self.marks else keep).append(h)
        return keep,usual

def review(known,events,findings):
    """What the report gets. Story numbers stay as they are, so gaps only mean something was left out."""
    fresh,missing=known.compare(events)
    keep,usual=known.split(events,findings)
    notes=[f'Compared with {known.total:,} records called good. {len(usual)} low or medium leads are the same there and were left out']
    if known.worry:
        notes.append(f'The good logs hold {known.worry} high {"lead" if known.worry==1 else "leads"} of their own. Look at those first, or the comparison hides trouble')
    if missing:
        notes.append('Not in the good logs, so not compared: '+', '.join(missing))
    return keep,dict(fresh={k:[dict(what=v,event=n,count=c) for v,n,c in rows] for k,rows in fresh.items()},expected=usual,compared=notes)

def new_records(known,events):
    """For searches: record number to the kinds of new things it shows."""
    out={}
    for e in events.values():
        kinds=[what for what,value in things(e) if what in known.things and value not in known.things[what]]
        if kinds:
            out[e['event']]=kinds
    return out
