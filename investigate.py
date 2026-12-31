"""Transparent heuristics for triage. Every match retains source ordinals."""
import os, re
from native import bursts, pairs
from collections import defaultdict
from datetime import datetime
from html import escape

def image(e):
    return re.split(r'[\\/]', e['fields'].get('image',''))[-1] or 'Unknown process'

def analyze(events):
    hits = bursts(events)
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
                    r'\\currentversion\\run(?:once)?\\[^\\]+$',f.get('targetobject',''),re.I):
                add('RL02','Startup registry value changed',
                    'A Run or RunOnce value was set. Installers also make these changes.',
                    'Inspect the value data and signing certificate of the referenced program. Verify the change with the endpoint owner.',e)
            if len(starts)!=1 or not starts[0]['time']<=e['time']<=exit_time:
                continue
            if f.get('image')!=starts[0]['fields'].get('image') or not f.get('image'):
                continue
            if e['kind']=='Connection' and f.get('initiated','').lower()=='true' and f.get('destinationip'):
                connection=e
            if e['kind']=='File created/overwritten' and connection and f.get('targetfilename'):
                delta=(datetime.fromisoformat(e['time'])-datetime.fromisoformat(connection['time'])).total_seconds()
                if 0<delta<=60:
                    add('RL01','Outbound connection followed by a file write',
                        f'The same process connected to {connection["fields"]["destinationip"]} and wrote {f["targetfilename"]} {delta:g} s later. Timing alone cannot establish the file source.',
                        'Compare proxy or flow records with the file hash and check whether the file later ran. Updaters commonly match this pattern.',
                        connection,e)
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
    return sorted(hits,key=lambda h:({'RL04':0,'RL02':1,'RL01':2,'RL03':3}[h['rule']],h['evidence']))

def save(path,content):
    """Create a new private file. Never follows or replaces an existing one."""
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with open(fd,'w',encoding='utf8') as out:
        out.write(content)

def safe(v):
    return escape(re.sub(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]','?',str(v)))

def report_html(report,events,commands):
    import base64, hashlib, json
    from pathlib import Path
    asset=Path(__file__).with_name('ui')
    js=(asset/'app.js').read_text(encoding='utf8').strip()
    styles=(asset/'style.css').read_text(encoding='utf8')
    digest=base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()
    allowed='channel domain logontype creatorpid image processid parentimage user integritylevel hashes sourceip sourceport destinationip destinationport protocol initiated targetfilename targetobject queryname querystatus newname repeats'.split()
    if commands:
        allowed+=['commandline','parentcommandline','details']
    rows=[]
    for e in events.values():
        f=e['fields']
        fields={k:safe_text(f[k]) for k in allowed if f.get(k)}
        rows.append([e['event'],e['time'],safe_text(e['host']),e['kind'],safe_text(image(e)),
                     fields,e['id'],safe_text(e['record']),e['guid'],e['parent']])
    data={k:report[k] for k in ('source','sha256','ignored','findings','focus','excluded','boundary') if k in report}
    data.update(rows=rows,path=[e['event'] for e in report.get('lineage',[])],
                branch=[e['event'] for e in report.get('activity',[])],sensitive=commands)
    blob=json.dumps(data,ensure_ascii=True,separators=(',',':')).replace('<',r'\u003c').replace('>',r'\u003e').replace('&',r'\u0026')
    template=(asset/'layout.html').read_text(encoding='utf8')
    return template.replace('@HASH@',digest).replace('@CSS@',styles).replace('@JS@',js).replace('@DATA@',blob)

def safe_text(v):
    return re.sub(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]','?',str(v))
