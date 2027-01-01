# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Turn native records into one event shape shared by tracing, checks and reports."""
import functools, gc, hashlib, json, os, re, subprocess, uuid
from datetime import datetime, timezone
from pathlib import Path
import xml.etree.ElementTree as ET
import audit, evtx, native, textlogs, winjson

SYSMON={1:'Start',2:'File time changed',3:'Connection',4:'Sensor state changed',5:'Exit',16:'Sensor settings changed',27:'Program file blocked',29:'Program file written',6:'Driver loaded',7:'Library loaded',8:'Remote thread',
        9:'Raw disk read',10:'Process opened',11:'File created/overwritten',12:'Registry object',13:'Registry value',
        14:'Registry rename',15:'File stream',17:'Pipe created',18:'Pipe connected',19:'WMI filter',20:'WMI consumer',
        21:'WMI binding',22:'DNS query',23:'File deletion',25:'Process changed',26:'File deletion'}
SECURITY={4608:'System start',4624:'Login accepted',4625:'Login failed',4648:'Explicit credentials',4657:'Registry value',
          4662:'Directory access',4688:'Process audit',4689:'Exit',4697:'Service installed',4698:'Task created',
          4702:'Task updated',4719:'Audit policy changed',4720:'Account created',4724:'Password reset',
          4726:'Account deleted',4728:'Group member added',4732:'Group member added',4738:'Account changed',
          4756:'Group member added',4768:'Kerberos ticket',4769:'Kerberos service ticket',4771:'Kerberos failure',
          4776:'Credential check',5140:'Share access',5145:'Share access',5136:'Directory changed',4663:'Object access',
          4656:'Object access',4672:'Privileged login',4699:'Task deleted',4704:'Right assigned',4742:'Computer changed',
          4616:'Clock changed',4634:'Logout',4647:'Logout',4722:'Account enabled',4723:'Password change',4725:'Account disabled',
          4729:'Group member removed',4733:'Group member removed',4757:'Group member removed',4740:'Account locked',
          4741:'Computer created',4743:'Computer deleted',4765:'Identity history added',4766:'Identity history added',
          4767:'Account unlocked',4778:'Session reconnected',4779:'Session disconnected',4781:'Account renamed',
          4794:'Recovery password set',4798:'Group looked up',4799:'Group looked up',4886:'Certificate requested',
          4887:'Certificate issued',4946:'Firewall rule added',4947:'Firewall rule changed',4948:'Firewall rule deleted',
          4706:'Trust added',4882:'Certificate authority changed',4950:'Firewall setting changed',5137:'Directory entry created',5142:'Share created',5144:'Share deleted',5156:'Connection',6416:'Device connected'}
DEFENDER={1116:'Malware found',1006:'Malware found',1015:'Malware found',1117:'Malware handled',1118:'Malware not removed',1119:'Malware not removed',
          1013:'Protection history cleared',1121:'Protection rule hit',5001:'Protection off',5007:'Protection changed',5010:'Protection off',
          5012:'Protection off',5013:'Protection change blocked'}
FIREWALL={2004:'Firewall rule added',2071:'Firewall rule added',2097:'Firewall rule added',2005:'Firewall rule changed',2073:'Firewall rule changed',
          2006:'Firewall rule deleted',2052:'Firewall rule deleted',2033:'Firewall rule deleted',2059:'Firewall rule deleted'}
RESTRICT={8003:'Program would be blocked',8004:'Program blocked',8006:'Program would be blocked',8007:'Program blocked'}
PROVIDERS={
 'microsoft-windows-sysmon':('sysmon',SYSMON),'linux-sysmon':('sysmon',SYSMON),'sysmon':('sysmon',SYSMON),
 'microsoft-linux-sysmon':('sysmon',SYSMON),
 'microsoft-windows-security-auditing':('security',SECURITY),
 'microsoft-windows-eventlog':('eventlog',{1102:'Log cleared',104:'Log cleared',1100:'Logging stopped'}),
 'service control manager':('system',{7045:'Service installed',7040:'Service changed',7031:'Service crashed',7034:'Service crashed'}),
 'eventlog':('system',{6005:'System start',6006:'System stop',6008:'Unexpected shutdown'}),
 'microsoft-windows-kernel-general':('system',{1:'Clock changed'}),'user32':('system',{1074:'Shutdown requested'}),
 'microsoft-windows-windows firewall with advanced security':('firewall',FIREWALL),
 'microsoft-windows-applocker':('applocker',RESTRICT),
 'microsoft-windows-codeintegrity':('codeintegrity',{3076:'Program would be blocked',3077:'Program blocked'}),
 'microsoft-windows-dns-client':('dns-client',{3008:'DNS query'}),
 'microsoft-windows-winrm':('winrm',{6:'Remote shell opened',91:'Remote shell received'}),
 'microsoft-windows-terminalservices-clientactivex':('rdpclient',{1024:'Remote desktop opened'}),
 'microsoft-windows-printservice':('printservice',{307:'Document printed',316:'Printer driver added',808:'Printer part failed'}),
 'microsoft-windows-driverframeworks-usermode':('usb',{2003:'Device connected'}),
 'msiinstaller':('application',{1033:'Software installed',1034:'Software removed'}),
 'application error':('application',{1000:'Program crashed'}),
 'esent':('application',{216:'Database moved',325:'Database created',327:'Database closed'}),
 'microsoft-windows-powershell':('powershell',{4104:'Script text',4103:'Script command'}),
 'microsoft-windows-windows defender':('windefend',DEFENDER),
 'microsoft-windows-taskscheduler':('taskscheduler',{106:'Task created',140:'Task updated',141:'Task deleted',200:'Task ran'}),
 'microsoft-windows-wmi-activity':('wmi',{5861:'WMI binding'}),
 'microsoft-windows-terminalservices-remoteconnectionmanager':('rdp',{1149:'Remote desktop login'}),
 'powershell':('powershell',{800:'Script command',400:'Script engine started'}),
 'mssqlserver':('mssql',{15457:'Database setting',18456:'Login failed',33205:'Database change',17115:'Database started'}),
 'msexchange cmdletlogs':('exchange',{1:'Mail server command',6:'Mail server command'}),
 'microsoft-windows-dnsserver':('dns-server',{515:'DNS entry created'}),
 'microsoft-windows-dns-server-service':('dns-server',{150:'DNS library failed',770:'DNS library loaded'}),
 'microsoft-windows-bits-client':('bits',{59:'Background transfer'}),
 'microsoft-windows-terminalservices-localsessionmanager':('rdp',{21:'Remote desktop login',25:'Remote desktop login',23:'Session disconnected',24:'Session disconnected'}),
}

def source_of(name):
    name=name.lower()
    return PROVIDERS.get('mssqlserver' if name.startswith('mssql$') else name)

def wanted(provider,ident):
    source=source_of(provider)
    return bool(source) and ident in source[1]

def steady(work):
    """Python keeps looking for unused objects while a case grows. Nothing is unused then, so that waits."""
    @functools.wraps(work)
    def run(*a,**k):
        on=gc.isenabled()
        gc.disable()
        try:
            return work(*a,**k)
        finally:
            if on:
                gc.enable()
    return run

# The same few names, identities and times come back in most records.
lower=functools.lru_cache(4096)(str.lower)

@functools.lru_cache(65536)
def guid(value):
    try:
        g=uuid.UUID(value.strip())
        if g.int:
            return str(g)
    except ValueError:
        pass
    return ''

TIME=re.compile(r'^\s*(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:[.,](\d+))?\s*(Z|[+-]\d\d:?\d\d)?\s*$')
@functools.lru_cache(4096)
def when(text):
    """Any of the time styles found in event logs, as UTC. Returns '' when it is not a time."""
    m=TIME.match(re.sub('[\u200e\u200f]','',text))
    if not m:
        return ''
    zone='+00:00' if m[4] in (None,'Z') else m[4]
    try:
        t=datetime.fromisoformat(f"{m[1]}T{m[2]}.{(m[3] or '0')[:6]:0<6}{zone}")
        return (t if zone=='+00:00' else t.astimezone(timezone.utc)).isoformat()
    except (ValueError,OverflowError):
        return ''

def event(n,el):
    """One supported event from XML, or None."""
    for node in el.iter():
        node.tag=node.tag.split('}')[-1]
    system=el.find('System')
    if system is None:
        return shape(n,None)
    provider=system.find('Provider')
    return shape(n,provider.items() if provider is not None else None,*(system.findtext(k,'') for k in ('EventID','Computer','EventRecordID')),
                 [x.get('SystemTime','') for x in system.findall('TimeCreated')],
                 [(d.get('Name') or '',d.text or '') for d in el.findall('EventData/Data')],
                 [(d.tag,d.text or '') for d in el.findall('UserData/*//*') if not len(d)])

def shape(n,provider,ident='',computer='',record='',times=(),data=(),user=()):
    """One supported event, or None. Raises ValueError for records that contradict themselves."""
    if provider is None and not ident and not computer:
        raise ValueError(f'Missing System in event {n}')
    provider=dict(provider or ())
    source=source_of(provider.get('Name') or provider.get('EventSourceName') or '')
    kind=int(ident or 0)
    if not source or kind not in source[1]:
        return None
    channel,kinds=source
    fields,loose={},[]
    for name,text in data:
        key=lower(name)
        if not key:
            loose.append(text)
            continue
        if key in fields:
            raise ValueError(f'Duplicate field in event {n}')
        fields[key]=text
    for name,text in user:
        fields.setdefault(lower(name),text)
    host=lower(computer.strip())
    if not host:
        return None
    t=when(fields.get('utctime','')) or next((when(x) for x in times),'')
    if not t:
        return None
    if loose and channel in ('exchange','mssql','powershell','application','system'):
        fields['payload' if channel=='powershell' else 'message']='\n'.join(loose)
    e=dict(event=n,id=kind,record=record,host=host,time=t,kind=kinds[kind],guid='',parent='',provider=provider.get('Name') or '',
           product='linux' if channel=='sysmon' and 'linux' in provider.get('Name','').lower() else 'windows',channel=channel,fields=fields)
    f=fields
    if channel=='sysmon':
        e.update(guid=guid(f.get('processguid') or f.get('sourceprocessguid') or f.get('sourceprocessguid'.upper(),'') or ''),
                 parent=guid(f.get('parentprocessguid','')))
        if kind in (8,10) and 'sourceimage' in f:
            f['image']=f['sourceimage']
        if not e['guid'] and kind not in (4,6,16,19,20,21,25):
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
    elif kind==33205:
        # The database writes its audit as lines of name:value inside one text.
        told=dict(re.findall(r'^(action_id|server_principal_name|object_name|statement):([^\n]*)',f.get('message',''),re.M))
        ip=re.search(r'<address>([\da-fA-F.:]{3,45})</address>|CLIENT: ([\da-fA-F.:]{3,45})\]',f.get('message',''))
        if told.get('action_id','').strip() in ('LGIF','LGIS'):
            ok=told['action_id'].strip()=='LGIS'
            e.update(native.auth(n,host,e['time'],told.get('server_principal_name','').strip(),(ip[1] or ip[2]) if ip else '',ok,'mssql',e['record'],'','3'),
                     product='windows',channel='mssql',id=kind)
            e['fields']['image']='SQL Server login'
        else:
            whole=re.search(r'^statement:(.*?)(?=^additional_information:|\Z)',f.get('message',''),re.M|re.S)
            f.update(message=whole[1].strip() if whole else '',user=told.get('server_principal_name','').strip(),image='SQL Server')
    elif channel=='exchange':
        f.update(message=' '.join(loose[:2]),user=loose[2] if len(loose)>2 else '',image='Exchange')
    elif kind==4688:
        f.update(image=f.get('newprocessname',''),parentimage=f.get('parentprocessname',''),creatorpid=f.get('processid',''),
                 processid=f.get('newprocessid',''),user=f.get('subjectusername',''),channel='Security')
    elif kind==4689:
        f.update(image=f.get('processname',''),user=f.get('subjectusername',''))
    elif kind==4657:
        f.update(targetobject=f.get('objectname','')+'\\'+f.get('objectvaluename',''),details=f.get('newvalue',''),image=f.get('processname',''))
    elif kind==5156 and channel=='security':
        out=f.get('direction','')=='%%14593'
        f.update(image=f.get('application',''),initiated=str(out).lower(),sourceip=f.get('sourceaddress',''),destinationip=f.get('destaddress',''),
                 destinationport=f.get('destport',''))
    elif channel=='security':
        f.setdefault('user',f.get('subjectusername',''))
        f['user']=f['user'] or f.get('targetusername','')
        f.setdefault('image',f.get('processname',''))
    if kind==4697:
        f['imagepath']=f.get('servicefilename','')
    elif e['kind']=='Clock changed':
        old,new=when(f.get('previoustime') or f.get('oldtime','')),when(f.get('newtime',''))
        if not old or not new:
            return None
        moved=abs((datetime.fromisoformat(new)-datetime.fromisoformat(old)).total_seconds())
        if moved<1:
            return None
        f.update(oldtime=old,newtime=new,moved=str(int(moved)))
    elif e['kind'] in ('Session reconnected','Session disconnected') and channel=='security':
        f.update(user=f.get('accountname',''),sourceip=f.get('clientaddress',''))
    elif channel=='firewall':
        f.update(image=f.get('modifyingapplication',''),targetfilename=f.get('applicationpath',''))
    elif channel in ('applocker','codeintegrity'):
        f['image']=f.get('fullfilepath') or f.get('filepath') or f.get('file name') or f.get('filenamebuffer','')
    elif channel=='rdpclient':
        f['destinationhost']=f.get('value','')
    elif channel=='powershell' and kind==400:
        m=re.search(r'HostApplication=([^\n]*)',f.get('payload',''))
        v=re.search(r'EngineVersion=([\d.]+)',f.get('payload',''))
        f.update(commandline=m[1].strip() if m else '',engineversion=v[1] if v else '',image='powershell.exe',data=f.get('payload',''))
    elif channel=='application' and loose:
        if kind==1000:
            f.update(image=loose[0],note='in '+loose[3] if len(loose)>3 else '')
        elif kind in (1033,1034):
            f['note']=loose[0]
        elif 'ntds.dit' not in f['message'].lower():
            return None
        else:
            f['targetfilename']=next((x for x in loose if 'ntds.dit' in x.lower()),'')
    elif channel=='usb':
        f['deviceid']=f.get('instanceid') or f.get('instance','')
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
            out+=sorted(x for x in p.rglob('*') if x.is_file() and re.search(r'\.(?:evtx|xml|jsonl?|log(?:\.\d+)?)$|(?:^|_)access_log(?:[.-]\d+)?$|^(?:secure|messages|syslog)(?:[.-]\d+)?$',x.name,re.I))
        else:
            out.append(p)
    return out

def hostname(path):
    # Most audit logs do not say which machine they came from, so the file name stands in.
    stem=re.sub(r'(?:[-_.]?(?:audit|access))?(?:\.log)?(?:\.\d+)?$','',path.name)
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

FASTER='rootline-fast 1'
def fast_reader():
    """The optional Rust reader, only from Rootline's own folder. ROOTLINE_PYTHON=1 turns it off."""
    if os.environ.get('ROOTLINE_PYTHON'):
        return None
    here=Path(__file__).resolve().parent
    name='rootline-fast'+('.exe' if os.name=='nt' else '')
    return next((p for p in (here/'fast'/'target'/'release'/name,here/name) if p.is_file()),None)

def fast(path,tool,start,notes):
    """Events from the Rust reader, or None when it is missing something. It must agree with section()."""
    table=''.join(f"{name}\t{','.join(map(str,kinds))}\n" for name,(_,kinds) in PROVIDERS.items())
    out=[]
    wrong=skipped=0
    tail=None
    try:
        with subprocess.Popen([str(tool),str(Path(path).resolve())],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as p:
            p.stdin.write(table.encode())
            p.stdin.close()
            if p.stdout.readline().decode('ascii','replace').strip()!=FASTER:
                p.kill()
                return None
            for line in p.stdout:
                row=json.loads(line)
                if isinstance(row,dict):
                    tail=row
                    continue
                try:
                    e=shape(start+row[0],*row[1:])
                except ValueError:
                    wrong+=1
                    continue
                if e:
                    out.append(e)
                else:
                    skipped+=1
        if p.returncode or tail is None:
            return None
    except (OSError,json.JSONDecodeError):
        return None
    damaged=tail['damaged']+wrong
    notes.update(damaged=damaged,chunks_changed=tail['chunks_changed'],gaps=tail['gaps'],total=tail['total'],ignored=tail['skipped']+skipped+damaged)
    return out

def windows_log(path,raw,start,notes):
    tool=fast_reader()
    found=fast(path,tool,start,notes) if tool else None
    if found is not None:
        yield from found
        return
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
    if winjson.looks_like(data):
        total=ignored=damaged=0
        for total,obj in enumerate(winjson.objects(data),1):
            e=None
            try:
                row=winjson.record(obj)
                e=shape(start+total,*row) if row else None
                damaged+=obj is None
            except ValueError:
                damaged+=1
            if e:
                yield e
            else:
                ignored+=1
        notes.update(total=total,ignored=ignored,damaged=damaged)
        return
    # A login name can contain "<Event ", so sshd lines never decide the format.
    xml=not data.lstrip().startswith('{') and any(re.search(r'<Event(?=[\s>])',s) and not native.LINE.match(s)
                                                and not audit.HEAD.match(s) for s in data.splitlines())
    if not xml:
        mine=[]
        found,ignored=(audit.read(data,hostname(path),mine) if audit.looks_like(data) else
                       textlogs.web(data,hostname(path)) if textlogs.is_web(data) else textlogs.read(data,year,offset))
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

@steady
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
