"""Read-only native sources. A snapshot is current state, never historical audit data."""
import hashlib, ipaddress, json, os, re, socket, subprocess, sys
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

def stamp(seconds):
    return datetime.fromtimestamp(seconds,timezone.utc).isoformat()

def auth(i,host,t,user,ip,ok,channel,record='',domain='',mode='ssh'):
    return dict(event=i,host=host.lower(),time=t,kind='Login accepted' if ok else 'Login failed',
                guid=f'auth:{i}',parent='',id=(4624 if ok else 4625) if channel=='Security' else 'SSH',
                record=record,fields=dict(user=user,sourceip=ip,domain=domain,logontype=mode,
                image='sshd' if channel!='Security' else 'Windows logon',channel=channel))

def windows(i,kind,host,t,record,f):
    if kind==4688:
        f.update(image=f.get('newprocessname',''),parentimage=f.get('parentprocessname',''),
                 creatorpid=f.get('processid',''),processid=f.get('newprocessid',''),
                 user=f.get('subjectusername',''),channel='Security')
        return dict(event=i,host=host,time=t,kind='Process audit',guid=f'audit:{i}',
                    parent='',id=kind,record=record,fields=f)
    return auth(i,host,t,f.get('targetusername',''),f.get('ipaddress',''),kind==4624,
                'Security',record,f.get('targetdomainname',''),f.get('logontype',''))

SSHD=('sshd','sshd-session','sshd-auth')
# The date is matched strictly so text inside another program's message cannot pose as an sshd line.
LINE=re.compile(r'^(\d{4}-\d\d-\d\d[T ]\S+|[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d) (\S+) sshd(?:-session|-auth)?\[\d+\]: (.*)$')
# The user name is chosen by whoever connects and may contain " from 192.0.2.1 port 22".
# Matching greedily up to the end keeps the address that sshd itself wrote last.
LOGIN=re.compile(r'^(Failed|Accepted) (?:password|publickey|keyboard-interactive(?:/pam)?) for (invalid user )?(.*) from (\S+) port \d+(?: ssh2)?(?:: .*)?$')
REPEAT=re.compile(r'^message repeated (\d{1,9}) times: \[ (.*)\]$')

def ssh(data,year=None,offset=None):
    events={}
    for i,line in enumerate(data.splitlines(),1):
        if line.lstrip().startswith('{'):
            obj=json.loads(line)
            # _COMM is recorded by journald. SYSLOG_IDENTIFIER is whatever the sender claims.
            if not isinstance(obj,dict) or (obj.get('_COMM') or obj.get('SYSLOG_IDENTIFIER')) not in SSHD:
                continue
            msg=obj.get('MESSAGE','')
            if isinstance(msg,list):
                msg=bytes(msg).decode('utf8','backslashreplace')
            if not isinstance(msg,str):
                continue
            host=obj.get('_HOSTNAME','')
            t=stamp(int(obj.get('__REALTIME_TIMESTAMP','0'))/1e6)
            if not host or not obj.get('__REALTIME_TIMESTAMP'):
                continue
        else:
            m=LINE.match(line)
            if not m:
                continue
            date,host,msg=m.groups()
            if year and offset is not None and not date[:1].isdigit():
                date=datetime.strptime(f'{year} {date} {offset}','%Y %b %d %H:%M:%S %z')
            elif date[:1].isdigit():
                date=datetime.fromisoformat(date.replace('Z','+00:00'))
                if not date.tzinfo:
                    raise ValueError('SSH timestamps require a timezone')
            else:
                raise ValueError('For classic syslog supply --year and --offset +0000 using the actual source zone')
            t=date.astimezone(timezone.utc).isoformat()
        repeated=REPEAT.match(msg)
        match=LOGIN.match(repeated[2] if repeated else msg)
        if match:
            status,invalid,user,ip=match.groups()
            events[i]=auth(i,host,t,user,ip,status=='Accepted','OpenSSH',str(i))
            events[i]['fields']['invaliduser']=bool(invalid)
            if repeated:
                events[i]['fields']['repeats']=repeated[1]
    if not events:
        raise ValueError('No supported SSH authentication messages')
    return events,len(data.splitlines())-len(events)

def bursts(events):
    queues=defaultdict(deque)
    hits=[]
    for e in sorted((r for r in events.values() if r['kind'].startswith('Login ')),key=lambda x:x['time']):
        f=e['fields']
        if not f['user'] or f['user']=='-' or f['logontype'] not in ('ssh','3','10'):
            continue
        try:
            ip=ipaddress.ip_address(f['sourceip'])
        except ValueError:
            continue
        if ip.is_unspecified or ip.is_loopback:
            continue
        key=(e['host'],f['channel'],f['domain'],f['user'],ip,f['logontype'])
        q=queues[key]
        t=datetime.fromisoformat(e['time'])
        while q and (t-q[0][0]).total_seconds()>300:
            q.popleft()
        if e['kind']=='Login failed':
            q.append((t,e['event'],int(f.get('repeats',1))))
        else:
            prior=[n for when,n,_ in q if when<t]
            count=sum(times for when,_,times in q if when<t)
            if count>=3:
                hits.append(dict(rule='RL04',title='Login accepted after repeated failures',
                     reason=f"{count} failures before a successful login for {f['user']} from {ip} within five minutes. Mistyped credentials and shared addresses can produce this sequence.",
                     check='Confirm the source with the account owner. Review session activity and MFA records before attributing compromise.',
                     evidence=prior+[e['event']]))
            q.clear()
    return hits

def snapshot(pid):
    if not sys.platform.startswith('linux'):
        raise ValueError('Live PID collection requires Linux')
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    epoch=int(re.search(r'^btime (\d+)',Path('/proc/stat').read_text(),re.M)[1])
    hz=os.sysconf('SC_CLK_TCK')
    host=socket.gethostname()
    def stat(n):
        raw=Path(f'/proc/{n}/stat').read_bytes()
        tail=raw[raw.rindex(b')')+2:].split()
        return int(tail[1]),int(tail[19]),raw[raw.index(b'(')+1:raw.rindex(b')')].decode(errors='replace')
    rows={}
    current=pid
    while current>0 and current not in rows:
        try:
            parent,tick,name=stat(current)
        except (FileNotFoundError,PermissionError):
            break
        rows[current]=(parent,tick,name)
        current=parent
    if not rows:
        raise ValueError('Process not visible')
    events={}
    for i,(n,state) in enumerate(rows.items(),1):
        if stat(n)!=state:
            raise ValueError('Process changed during collection, retry')
        parent,tick,name=state
        events[i]=dict(event=i,id='procfs',record=str(n),host=host,time=stamp(epoch+tick/hz),
              kind='Start',guid=f'{boot}:{n}:{tick}',
              parent=f'{boot}:{parent}:{rows[parent][1]}' if parent in rows else '',
              fields=dict(image=name,processid=str(n),channel='procfs snapshot'))
    digest=hashlib.sha256(json.dumps(events,sort_keys=True).encode()).hexdigest()
    return events,dict(supported=len(events),ignored=0,sha256=digest,source='Live Linux snapshot • current parents only')

def evtx(path):
    if sys.platform!='win32':
        raise ValueError('EVTX requires Windows. Export XML with Get-WinEvent on the source first.')
    code="""$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
Get-WinEvent -Path ([System.Management.Automation.WildcardPattern]::Escape($env:ROOTLINE_INPUT)) -Oldest | ForEach-Object { $_.ToXml() }"""
    exe=Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
    result=subprocess.run([str(exe),'-NoProfile','-NonInteractive','-Command',code],
          env=dict(os.environ,ROOTLINE_INPUT=str(Path(path).resolve())),stdout=subprocess.PIPE,check=True)
    return result.stdout

def pairs(events):
    """Possible independent observations, never identity edges."""
    groups=defaultdict(list)
    for e in events.values():
        if e['id'] not in (1,4688):
            continue
        f=e['fields']
        try:
            pid=int(f.get('processid',''),0)
        except ValueError:
            continue
        if pid>0 and f.get('image'):
            groups[e['host'],pid,f['image'].casefold()].append(e)
    result={}
    for group in groups.values():
        ordered=sorted(group,key=lambda e:e['time'])
        times=[datetime.fromisoformat(e['time']) for e in ordered]
        for j in range(1,len(group)):
            if ordered[j]['id']==ordered[j-1]['id'] or (times[j]-times[j-1]).total_seconds()>1:
                continue
            if j>1 and (times[j]-times[j-2]).total_seconds()<=1:
                continue
            if j+1<len(group) and (times[j+1]-times[j-1]).total_seconds()<=1:
                continue
            if j>1 and (times[j-1]-times[j-2]).total_seconds()<=1:
                continue
            if j+1<len(group) and (times[j+1]-times[j]).total_seconds()<=1:
                continue
            a,b=ordered[j-1]['event'],ordered[j]['event']
            result[a]=b
            result[b]=a
    return result
