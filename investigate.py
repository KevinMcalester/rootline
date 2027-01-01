# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Transparent heuristics for triage. Every match retains source ordinals."""
import os, re
import rules, rules_more
from evidence import steady
from native import bursts, pairs
from collections import defaultdict
from datetime import datetime
from html import escape

def image(e):
    return re.split(r'[\\/]', e['fields'].get('image',''))[-1] or 'Unknown process'

@steady
def analyze(events,extra=(),indicators=None):
    hits = bursts(events)+rules.scan(events,extra)+(indicators.leads(events) if indicators else [])
    groups = defaultdict(list)
    for e in events.values():
        groups[e['host'],e['guid']].append(e)
    def add(rule,title,reason,check,*rows):
        hits.append(dict(rule=rule,title=title,reason=reason,check=check,
                         evidence=[r['event'] for r in rows]))
    for rows in groups.values():
        rows.sort(key=lambda r:r['time'])
        starts = [r for r in rows if r['kind']=='Start']
        exit_time = min((r['time'] for r in rows if r['kind']=='Exit'),default='~')
        connection = None
        for e in rows:
            f = e['fields']
            if e['kind'] in ('Start','Process audit') and image(e).lower()=='certutil.exe' and re.search(
                    r'\.(pfx|p12)(?=[\s"]|$)',f.get('commandline',''),re.I):
                add('RL03','Certificate bundle referenced',
                    'Certutil named a PFX or P12 file. The command alone does not prove a private key was exported.',
                    'Confirm the operator and certificate maintenance window. Check file access and any subsequent copies.',e)
            if e['kind']=='Registry value' and re.search(
                    r'\\currentversion\\(?:policies\\explorer\\)?run(?:once|services|onceex)?\\[^\\]+$',f.get('targetobject',''),re.I):
                add('RL02','Startup registry value changed',
                    'A Run or RunOnce value was set. Installers also make these changes.',
                    'Inspect the value data and signing certificate of the referenced program. Verify the change with the endpoint owner.',e)
                # Installed programs belong here. Anything else deserves a closer look.
                if re.search(r'^"?c:\\program files[^"&|]*$|^"c:\\program files[^"]*"[^&|]*$',f.get('details','').lower()):
                    hits[-1]['level']='low'
            if len(starts)!=1 or not starts[0]['time']<=e['time']<=exit_time:
                continue
            if f.get('image')!=starts[0]['fields'].get('image') or not f.get('image'):
                continue
            if e['kind']=='Connection' and f.get('initiated','').lower()=='true' and f.get('destinationip') and f.get('destinationport')!='53' and not f['destinationip'].startswith(('127.','::1','0.0.0.0')):
                connection=e
            if e['kind']=='File created/overwritten' and connection and f.get('targetfilename'):
                delta=(datetime.fromisoformat(e['time'])-datetime.fromisoformat(connection['time'])).total_seconds()
                if 0<delta<=60:
                    add('RL01','Outbound connection followed by a file write',
                        f'The same process connected to {connection["fields"]["destinationip"]} and wrote {f["targetfilename"]} {delta:g} s later. Timing alone cannot establish the file source.',
                        'Compare proxy or flow records with the file hash and check whether the file later ran. Updaters commonly match this pattern.',
                        connection,e)
    # One lead per program and host. A busy updater is still one question to answer.
    same={}
    for h in [h for h in hits if h['rule']=='RL01']:
        e=events[h['evidence'][0]]
        first=same.setdefault((e['host'],e['fields']['image'].lower()),h)
        if first is not h:
            first['evidence']+=h['evidence']
            hits.remove(h)
    possible=pairs(events)
    certs={h['evidence'][0]:h for h in hits if h['rule']=='RL03'}
    merged=set()
    for n,h in certs.items():
        other=possible.get(n)
        if other in certs and events[n]['id']==1:
            h['evidence'].append(other)
            h['reason']+=' Possible duplicate observation in Security 4688 based on host, PID, image and time.'
            merged.add(other)
    hits=[h for h in hits if h['rule']!='RL03' or h['evidence'][0] not in merged]
    for h in hits:
        for key,v in OLD.get(h['rule'],{}).items():
            h.setdefault(key,v)
    return stories(events,hits)

OLD={'RL01':dict(level='low',technique='T1105'),'RL02':dict(level='medium',technique='T1547.001'),
     'RL03':dict(level='medium',technique='T1552.004'),'RL04':dict(level='high',technique='T1110')}
WEIGHT={'high':5,'medium':2,'low':0.5}
ORDER={'high':0,'medium':1,'low':2}
# Long-running system programs start unrelated things, so a story does not continue above them.
TOP=set('services.exe svchost.exe explorer.exe wininit.exe winlogon.exe userinit.exe smss.exe csrss.exe taskeng.exe '
        'taskhostw.exe wmiprvse.exe systemd init launchd cron crond atd sshd sshd-session gnome-shell plasmashell dockerd '
        'containerd-shim containerd-shim-runc-v2 supervisord'.split())

def stories(events,hits):
    """Group leads that share a process tree, then put the strongest group first."""
    starts={}
    for e in events.values():
        if e['kind'] in ('Start','Process audit') and e['guid']:
            starts.setdefault((e['host'],e['guid']),e)
    def top(e):
        key=e['host'],e['guid']
        if e['fields'].get('session','4294967295')!='4294967295':
            return e['host'],'session',e['fields']['session']
        if not e['guid'] or e['guid'].startswith('auth:'):
            return e['host'],'event',e['event']
        seen={key}
        while True:
            row=starts.get(key)
            up=(e['host'],row['parent']) if row and row['parent'] else None
            owner=starts.get(up)
            if not owner or up in seen or image(owner).lower() in TOP:
                return key
            seen.add(up)
            key=up
    groups=defaultdict(list)
    for h in hits:
        groups[top(events[h['evidence'][0]])].append(h)
    ranked=[]
    for key,rows in groups.items():
        weights={h['rule']:WEIGHT[h['level']] for h in rows}
        when=sorted(events[n]['time'] for h in rows for n in h['evidence'][:50])
        ranked.append((-sum(weights.values()),when[0],when[-1],str(key),rows))
    ranked.sort(key=lambda g:g[:4])
    out=[]
    for n,(score,first,last,_,rows) in enumerate(ranked,1):
        for h in rows:
            h.update(story=n,score=-score,first=first,last=last)
        out+=sorted(rows,key=lambda h:(ORDER[h['level']],h['evidence'][0]))
    return out

def save(path,content):
    """Create a new private file. Never follows or replaces an existing one."""
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with open(fd,'w',encoding='utf8') as out:
        out.write(content)

def safe(v):
    return escape(re.sub(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]','?',str(v)))

LIMIT=20000
def chosen(report,events):
    """Every record, or for very large captures the leads and what surrounds them."""
    if len(events)<=LIMIT:
        return list(events.values())
    keep={e['event'] for part in ('lineage','activity') for e in report.get(part,())}
    keep|={report['focus']} if report.get('focus') else set()
    for h in report['findings']:
        keep.update(h['evidence'][:200])
        if len(keep)>LIMIT*3//4:
            break
    trees={(events[n]['host'],events[n]['guid']) for n in keep if events[n]['guid']}
    trees|={(events[n]['host'],events[n]['parent']) for n in keep if events[n]['parent']}
    for e in events.values():
        if len(keep)>=LIMIT:
            break
        if (e['host'],e['guid']) in trees:
            keep.add(e['event'])
    return [events[n] for n in sorted(keep)]

def report_html(report,events,commands):
    import base64, hashlib, json
    from pathlib import Path
    asset=Path(__file__).with_name('ui')
    js=(asset/'app.js').read_text(encoding='utf8').strip()
    styles=(asset/'style.css').read_text(encoding='utf8')
    digest=base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()
    allowed='channel domain logontype creatorpid image processid parentimage user integritylevel hashes sourceip sourceport destinationip destinationport protocol initiated targetfilename targetobject queryname querystatus newname repeats targetimage grantedaccess servicename taskname targetusername targetuser group sharename relativetargetname pipename imageloaded signed url note session method status useragent referer devicedescription deviceid rulename applicationpath oldtime newtime engineversion state'.split()
    if commands:
        allowed+=['commandline','parentcommandline','details','imagepath','scriptblocktext','payload','message']
    rows=[]
    shown=chosen(report,events)
    for e in shown:
        f=e['fields']
        fields={k:safe_text(f[k])[:4000] for k in allowed if f.get(k)}
        rows.append([e['event'],e['time'],safe_text(e['host']),e['kind'],safe_text(image(e)),
                     fields,e['id'],safe_text(e['record']),e['guid'],e['parent']])
    data={k:report[k] for k in ('source','sha256','ignored','findings','focus','excluded','boundary') if k in report}
    inside={r[0] for r in rows}
    data['findings']=[{**h,'total':len(h['evidence']),'evidence':[n for n in h['evidence'] if n in inside][:500]} for h in report['findings']]
    data['findings']=[h for h in data['findings'] if h['evidence']]
    data.update(rows=rows,total=len(events),notes=[safe_text(n) for n in report.get('notes',())],path=[e['event'] for e in report.get('lineage',[])],
                branch=[e['event'] for e in report.get('activity',[])],sensitive=commands)
    blob=json.dumps(data,ensure_ascii=True,separators=(',',':')).replace('<',r'\u003c').replace('>',r'\u003e').replace('&',r'\u0026')
    template=(asset/'layout.html').read_text(encoding='utf8')
    return template.replace('@HASH@',digest).replace('@CSS@',styles).replace('@JS@',js).replace('@DATA@',blob)

def safe_text(v):
    return re.sub(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]','?',str(v))
