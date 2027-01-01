# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Turn native records into one event shape shared by tracing, checks and reports."""
import hashlib, os, re, uuid
from datetime import datetime, timezone
from pathlib import Path
import xml.etree.ElementTree as ET
import audit, evtx, native

SYSMON={1:'Start',2:'File time changed',3:'Connection',5:'Exit',6:'Driver loaded',7:'Library loaded',8:'Remote thread',
        9:'Raw disk read',10:'Process opened',11:'File created/overwritten',12:'Registry object',13:'Registry value',
        14:'Registry rename',15:'File stream',17:'Pipe created',18:'Pipe connected',19:'WMI filter',20:'WMI consumer',
        21:'WMI binding',22:'DNS query',23:'File deletion',25:'Process changed',26:'File deletion'}
SECURITY={4608:'System start',4624:'Login accepted',4625:'Login failed',4648:'Explicit credentials',4657:'Registry value',
          4662:'Directory access',4688:'Process audit',4689:'Exit',4697:'Service installed',4698:'Task created',
          4702:'Task updated',4719:'Audit policy changed',4720:'Account created',4724:'Password reset',
          4726:'Account deleted',4728:'Group member added',4732:'Group member added',4738:'Account changed',
          4756:'Group member added',4768:'Kerberos ticket',4769:'Kerberos service ticket',4771:'Kerberos failure',
          4776:'Credential check',5140:'Share access',5145:'Share access',5136:'Directory changed',4663:'Object access',
          4656:'Object access',4672:'Privileged login',4699:'Task deleted',4704:'Right assigned',4742:'Computer changed'}
PROVIDERS={
 'microsoft-windows-sysmon':('sysmon',SYSMON),'linux-sysmon':('sysmon',SYSMON),'sysmon':('sysmon',SYSMON),
 'microsoft-linux-sysmon':('sysmon',SYSMON),
 'microsoft-windows-security-auditing':('security',SECURITY),
 'microsoft-windows-eventlog':('eventlog',{1102:'Log cleared',104:'Log cleared'}),
 'service control manager':('system',{7045:'Service installed',7040:'Service changed'}),
 'eventlog':('system',{6005:'System start'}),
 'microsoft-windows-powershell':('powershell',{4104:'Script text',4103:'Script command'}),
 'microsoft-windows-windows defender':('windefend',{1116:'Malware found',1117:'Malware handled',5001:'Protection off',
    5007:'Protection changed',5010:'Protection off',5012:'Protection off'}),
 'microsoft-windows-taskscheduler':('taskscheduler',{106:'Task created',140:'Task updated',141:'Task deleted'}),
 'microsoft-windows-wmi-activity':('wmi',{5861:'WMI binding'}),
 'microsoft-windows-terminalservices-remoteconnectionmanager':('rdp',{1149:'Remote desktop login'}),
 'powershell':('powershell',{800:'Script command'}),
 'mssqlserver':('mssql',{15457:'Database setting',18456:'Login failed'}),
 'microsoft-windows-bits-client':('bits',{59:'Background transfer'}),
 'microsoft-windows-terminalservices-localsessionmanager':('rdp',{21:'Remote desktop login',25:'Remote desktop login'}),
}

def source_of(name):
    name=name.lower()
    return PROVIDERS.get('mssqlserver' if name.startswith('mssql$') else name)

def wanted(provider,ident):
    source=source_of(provider)
    return bool(source) and ident in source[1]

def guid(value):
    try:
        g=uuid.UUID(value.strip())
        if g.int:
            return str(g)
    except ValueError:
        pass
    return ''

TIME=re.compile(r'^\s*(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:[.,](\d+))?\s*(Z|[+-]\d\d:?\d\d)?\s*$')
def when(text):
    """Any of the time styles found in event logs, as UTC. Returns '' when it is not a time."""
    m=TIME.match(re.sub('[\u200e\u200f]','',text))
    if not m:
        return ''
    zone='+00:00' if m[4] in (None,'Z') else m[4]
    try:
        return datetime.fromisoformat(f"{m[1]}T{m[2]}.{(m[3] or '0')[:6]:0<6}{zone}").astimezone(timezone.utc).isoformat()
    except (ValueError,OverflowError):
        return ''

def event(n,el):
    """One supported event, or None. Raises ValueError for records that contradict themselves."""
    for node in el.iter():
        node.tag=node.tag.split('}')[-1]
    system=el.find('System')
    if system is None:
        raise ValueError(f'Missing System in event {n}')
    provider=system.find('Provider')
    source=source_of(provider.get('Name') or provider.get('EventSourceName') or '') if provider is not None else None
    kind=int(system.findtext('EventID','0') or 0)
    if not source or kind not in source[1]:
        return None
    channel,kinds=source
    fields,loose={},[]
    for d in el.findall('EventData/Data'):
        key=(d.get('Name') or '').lower()
        if not key:
            loose.append(d.text or '')
            continue
        if key in fields:
            raise ValueError(f'Duplicate field in event {n}')
        fields[key]=d.text or ''
    for d in el.findall('UserData/*//*'):
        if not len(d):
            fields.setdefault(d.tag.lower(),d.text or '')
    host=(system.findtext('Computer') or '').strip().lower()
    if not host:
        return None
    t=when(fields.get('utctime','')) or next((when(x.get('SystemTime','')) for x in system.findall('TimeCreated')),'')
    if not t:
        return None
    if loose and channel in ('mssql','powershell'):
        fields['payload' if channel=='powershell' else 'message']='\n'.join(loose)
    e=dict(event=n,id=kind,record=system.findtext('EventRecordID','') or '',host=host,time=t,kind=kinds[kind],guid='',parent='',
           product='linux' if channel=='sysmon' and 'linux' in provider.get('Name','').lower() else 'windows',channel=channel,fields=fields)
    f=fields
    if channel=='sysmon':
        e.update(guid=guid(f.get('processguid') or f.get('sourceprocessguid') or f.get('sourceprocessguid'.upper(),'') or ''),
                 parent=guid(f.get('parentprocessguid','')))
        if kind in (8,10) and 'sourceimage' in f:
            f['image']=f['sourceimage']
        if not e['guid'] and kind not in (6,19,20,21,25):
            return None
    elif kind in (4624,4625):
        base=native.auth(n,host,e['time'],f.get('targetusername',''),f.get('ipaddress',''),kind==4624,'Security',e['record'],
                         f.get('targetdomainname',''),f.get('logontype',''))
        base['fields']={**f,**base['fields']}
        e.update(guid=base['guid'],kind=base['kind'],fields=base['fields'])
    elif kind==18456:
        ip=re.search(r'([\da-fA-F.:]{3,})\]?\s*$',loose[-1] if loose else '')
        e.update(native.auth(n,host,e['time'],loose[0] if loose else '',ip[1] if ip else '',False,'mssql',e['record'],'','3'),product='windows',channel='mssql',id=kind)
        e['fields']['image']='SQL Server login'
    elif kind==4688:
        f.update(image=f.get('newprocessname',''),parentimage=f.get('parentprocessname',''),creatorpid=f.get('processid',''),
                 processid=f.get('newprocessid',''),user=f.get('subjectusername',''),channel='Security')
    elif kind==4689:
        f.update(image=f.get('processname',''),user=f.get('subjectusername',''))
    elif kind==4657:
        f.update(targetobject=f.get('objectname','')+'\\'+f.get('objectvaluename',''),details=f.get('newvalue',''),image=f.get('processname',''))
    elif channel=='security':
        f.setdefault('user',f.get('subjectusername',''))
        f['user']=f['user'] or f.get('targetusername','')
        f.setdefault('image',f.get('processname',''))
    if kind==4697:
        f['imagepath']=f.get('servicefilename','')
    if 'ipaddress' in f and 'sourceip' not in f:
        f['sourceip']=f['ipaddress'].removeprefix('::ffff:')
    return e

def link(events,hints=()):
    """Connect process records that only carry process numbers. A number counts only while that process is alive."""
    live={}
    above={}
    hints=sorted(hints)
    at=0
    order=sorted((e for e in events.values() if e['channel'] in ('security','auditd') or e['kind']=='System start'),
                 key=lambda e:(e['time'],e['event']))
    for e in order:
        f=e['fields']
        while at<len(hints) and hints[at][:2]<=(e['time'],e['event']):
            _,_,host,child,parent=hints[at]
            above[host,child]=parent
            at+=1
        if e['kind']=='System start':
            for table in (live,above):
                for key in [k for k in table if k[0]==e['host']]:
                    del table[key]
            continue
        if e['kind'].startswith('Login '):
            continue
        try:
            pid=int(f.get('processid') or '0',0)
            ppid=int(f.get('creatorpid') or '0',0)
        except ValueError:
            continue
        if not pid:
            continue
        key=(e['host'],e['channel'],pid)
        if e['kind'] in ('Start','Process audit'):
            # A shell often copies itself without starting a new program. Step over those copies.
            up,steps=ppid,0
            while (e['host'],e['channel'],up) not in live and (e['host'],up) in above and steps<20:
                up,steps=above[e['host'],up],steps+1
            parent=live.get((e['host'],e['channel'],up))
            named=f.get('parentimage','').casefold()
            if parent and parent is not e and (not named or named==parent['fields'].get('image','').casefold()):
                e['parent']=parent['guid']
                f.setdefault('parentimage',parent['fields'].get('image',''))
                f.setdefault('parentcommandline',parent['fields'].get('commandline',''))
            e['guid']=f"pid:{pid}:{e['event']}"
            live[key]=e
        else:
            owner=live.get(key)
            if owner:
                e['guid']=owner['guid']
            elif not e['guid']:
                up=live.get((e['host'],e['channel'],ppid))
                f['note']=f"process {pid} started before or outside this capture"+(f", parent #{up['event']}" if up else '')
            if e['kind']=='Exit':
                live.pop(key,None)

def files(paths):
    out=[]
    for p in paths:
        p=Path(p)
        if p.is_dir():
            out+=sorted(x for x in p.rglob('*') if x.is_file() and re.search(r'\.(?:evtx|xml|jsonl?|log(?:\.\d+)?)$',x.name,re.I))
        else:
            out.append(p)
    return out

def hostname(path):
    # Most audit logs do not say which machine they came from, so the file name stands in.
    stem=re.sub(r'(?:[-_.]?audit)?(?:\.log)?(?:\.\d+)?$','',path.name)
    return stem or 'this-host'

BIG=24*1024*1024

def section(raw,offsets):
    """Events of some chunks as (position, event), with the notes about them."""
    notes={}
    out=[]
    n=skipped=0
    for _,el in evtx.records(raw,notes,wanted,offsets):
        n+=1
        if el is None:
            skipped+=1
            continue
        try:
            e=event(n,el)
        except ValueError:
            notes['damaged']+=1
            continue
        if e:
            out.append(e)
        else:
            skipped+=1
    notes.update(total=n,skipped=skipped)
    return out,notes

def portion(job):
    path,offsets=job
    # Read only this worker's chunks. Offsets are renumbered to match.
    with open(path,'rb') as f:
        parts=[]
        for at in offsets:
            f.seek(at)
            parts.append(f.read(evtx.CHUNK).ljust(evtx.CHUNK,b'\0'))
    return section(b''.join(parts),list(range(0,len(parts)*evtx.CHUNK,evtx.CHUNK)))

def windows_log(path,raw,start,notes):
    offsets,damaged=evtx.layout(raw)
    workers=min(os.cpu_count() or 1,8)
    if len(raw)<BIG or workers<2:
        results=[section(raw,offsets)]
    else:
        from concurrent.futures import ProcessPoolExecutor
        step=max(16,len(offsets)//(workers*4))
        jobs=[(str(path),offsets[i:i+step]) for i in range(0,len(offsets),step)]
        with ProcessPoolExecutor(workers) as pool:
            results=list(pool.map(portion,jobs))
    notes.update(damaged=damaged,chunks_changed=0,gaps=[],total=0,ignored=0)
    last=None
    for found,part in results:
        for e in found:
            e['event']+=start+notes['total']
            if e['guid'].startswith('auth:'):
                e['guid']=f"auth:{e['event']}"
            yield e
        if last is not None and part['first'] is not None and part['first']!=last+1:
            notes['gaps'].append([last,part['first']])
        last=part['last'] or last
        notes['gaps']+=part['gaps']
        for key in ('damaged','chunks_changed','total'):
            notes[key]+=part[key]
        notes['ignored']+=part['skipped']
    notes['ignored']+=notes['damaged']

def parse(path,raw,year,offset,start,notes,hints):
    """Yield events of one file with source numbers beginning after start."""
    if raw[:8]==b'ElfFile\0':
        yield from windows_log(path,raw,start,notes)
        return
    if path.suffix.lower()=='.evtx':
        raise ValueError('Not a Windows event log, or its header is damaged')
    encoding='utf-16' if raw.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig'
    # Undecodable bytes are kept visible as \\xNN. Text logs may carry them, event XML may not.
    data=raw.decode(encoding,'backslashreplace')
    # A login name can contain "<Event ", so sshd lines never decide the format.
    xml=not data.lstrip().startswith('{') and any(re.search(r'<Event(?=[\s>])',s) and not native.LINE.match(s)
                                                and not audit.HEAD.match(s) for s in data.splitlines())
    if not xml:
        mine=[]
        found,ignored=audit.read(data,hostname(path),mine) if audit.looks_like(data) else native.ssh(data,year,offset)
        hints+=[(t,start+n,*rest) for t,n,*rest in mine]
        for i,e in found.items():
            e['event']=start+i
            yield e
        notes.update(total=len(data.splitlines()),ignored=ignored)
        return
    raw.decode(encoding)
    if re.search(r'<!DOCTYPE|<!ENTITY|<!--|<!\[CDATA\[',data,re.I):
        raise ValueError('Unsupported XML declaration, comment or CDATA')
    ignored=count=0
    for i,m in enumerate(re.finditer(r'<Event(?=[\s>])[^>]*>.*?</Event\s*>',data,re.S),1):
        count=i
        e=event(start+i,ET.fromstring(m[0]))
        if e:
            yield e
        else:
            ignored+=1
    if count!=len(re.findall(r'<Event(?=[\s>])',data)):
        raise ValueError('Incomplete XML event. Check for truncated logs.')
    notes.update(total=count,ignored=ignored)

def load(paths,year=None,offset=None):
    """Read one or more captures. Numbers continue from file to file."""
    todo=files(paths if isinstance(paths,(list,tuple)) else [paths])
    if not todo:
        raise ValueError('No evidence files found')
    events,sources,hints={},[],[]
    start=0
    for path in todo:
        raw=path.read_bytes()
        notes={}
        try:
            found=list(parse(path,raw,year,offset,start,notes,hints))
        except (ValueError,ET.ParseError) as err:
            if len(todo)==1:
                raise
            sources.append(dict(name=path.name,sha256=hashlib.sha256(raw).hexdigest(),supported=0,ignored=0,problem=str(err)[:200]))
            continue
        for e in found:
            e['source']=len(sources)
            events[e['event']]=e
        sources.append(dict(name=path.name,sha256=hashlib.sha256(raw).hexdigest(),supported=len(found),first=start+1,**notes))
        start+=notes['total']
    if not events:
        raise ValueError('No supported events. Check the provider, host and process identifiers. '+
                         '; '.join(s['name']+': '+s['problem'] for s in sources if s.get('problem'))[:400])
    link(events,hints)
    digest=sources[0]['sha256'] if len(sources)==1 else hashlib.sha256(''.join(s['sha256'] for s in sources).encode()).hexdigest()
    return events,dict(source=sources[0]['name'] if len(sources)==1 else f'{len(sources)} files',supported=len(events),ignored=sum(s['ignored'] for s in sources),sha256=digest,sources=sources)
