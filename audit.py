# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Linux audit log (audit.log, ausearch --raw) reader."""
import ipaddress, posixpath, re
from native import auth, stamp

HEAD=re.compile(r'^(?:node=(\S+) )?type=([A-Z_0-9]+) msg=audit\((\d+\.\d+):(\d+)\): ?(.*)$')
PAIR=re.compile(r'([\w\[\]]+)=("[^"]*"|\S*)')
KEEP={'SYSCALL','EXECVE','PATH','CWD','SOCKADDR','USER_AUTH','USER_LOGIN','USER_CMD','ADD_USER','DEL_USER',
      'ADD_GROUP','USER_MGMT','GRP_MGMT','SYSTEM_BOOT','SERVICE_STOP','CONFIG_CHANGE','ANOM_PROMISCUOUS'}
NAMES={('c000003e',59):'execve',('c000003e',322):'execveat',('c000003e',42):'connect',('c000003e',2):'open',
       ('c000003e',257):'openat',('c000003e',85):'creat',('c00000b7',221):'execve',('c00000b7',281):'execveat',
       ('c00000b7',203):'connect',('c00000b7',56):'openat',('40000003',11):'execve',('40000003',5):'open'}

def looks_like(data):
    return any(HEAD.match(s) for s in data[:20000].splitlines()[:20])

def plain(v):
    """Audit writes trusted text in quotes and anything unusual as hex."""
    if v.startswith('"'):
        return v.strip('"')
    if len(v)%2==0 and re.fullmatch(r'[0-9A-F]{2,}',v):
        return bytes.fromhex(v).decode('utf8','backslashreplace').rstrip('\0').replace('\0',' ')
    return '' if v in ('(null)','?','(none)') else v

def address(v):
    raw=bytes.fromhex(v) if re.fullmatch(r'(?:[0-9A-F]{2}){8,}',v) else b''
    family=int.from_bytes(raw[:2],'little')
    if family==2:
        return str(ipaddress.ip_address(raw[4:8])),str(int.from_bytes(raw[2:4],'big'))
    if family==10 and len(raw)>=24:
        ip=ipaddress.ip_address(raw[8:24])
        return str(ip.ipv4_mapped or ip),str(int.from_bytes(raw[2:4],'big'))
    return None

def read(data,host='this-host',hints=None):
    """hints receives (time, line, host, pid, parent pid) for every record, also from programs that only forked."""
    groups={}
    lines=0
    for n,line in enumerate(data.splitlines(),1):
        lines+=1
        m=HEAD.match(line)
        if not m or m[2] not in KEEP:
            continue
        node,kind,when,serial,body=m.groups()
        if hints is not None and kind=='SYSCALL':
            ids=re.search(r' ppid=(\d+) pid=(\d+) ',body)
            if ids:
                hints.append((stamp(float(when)),n,(node or host).lower(),int(ids[2]),int(ids[1])))
        g=groups.setdefault((node or host,when,serial),dict(line=n,rows=[]))
        g['rows'].append((kind,body))
    events={}
    for (node,when,serial),g in groups.items():
        for e in one(g['line'],node.lower(),stamp(float(when)),serial,g['rows']):
            events[e['event']]=e
            break
    return events,lines-len(events)

def named(body,key):
    # Enriched logs append resolved names in capitals: UID="root".
    m=re.search(r'(?<![A-Z_])'+key+'="([^"]*)"',body)
    return m[1] if m else ''

def one(line,host,time,serial,rows):
    def event(kind,ident,**fields):
        return dict(event=line,id=ident,record=serial,host=host,time=time,kind=kind,guid='',parent='',product='linux',
                    channel='auditd',fields={k:v for k,v in fields.items() if v not in ('',None)})
    kinds={k for k,_ in rows}
    if 'SYSCALL' in kinds:
        body=next(b for k,b in rows if k=='SYSCALL')
        f=dict(PAIR.findall(body))
        try:
            name=named(body,'SYSCALL') or NAMES.get((f.get('arch'),int(f.get('syscall','-1'))),'')
        except ValueError:
            return
        base=dict(image=plain(f.get('exe','')),processid=f.get('pid'),creatorpid=f.get('ppid'),
                  user=named(body,'UID') or f.get('uid'),loginuser=named(body,'AUID') or f.get('auid'),
                  terminal=plain(f.get('tty','')),session=f.get('ses'))
        good=f.get('success')=='yes'
        cwd=next((plain(dict(PAIR.findall(b)).get('cwd','')) for k,b in rows if k=='CWD'),'')
        if 'EXECVE' in kinds and good:
            args={}
            for k,b in rows:
                if k=='EXECVE':
                    for key,v in PAIR.findall(b):
                        m=re.fullmatch(r'a(\d+)(?:\[(\d+)\])?',key)
                        if m:
                            args.setdefault(int(m[1]),{})[int(m[2] or 0)]=v
            words=[plain(''.join(v.strip('"') if len(p)>1 else v for _,v in sorted(p.items()))) for _,p in sorted(args.items())]
            yield event('Start','execve',commandline=' '.join(words),currentdirectory=cwd,**base)
        elif name=='connect' or 'SOCKADDR' in kinds and name not in ('bind','accept','accept4','sendto','sendmsg'):
            for k,b in rows:
                if k=='SOCKADDR':
                    where=address(dict(PAIR.findall(b)).get('saddr','')[:56])
                    if where:
                        yield event('Connection','connect',destinationip=where[0],destinationport=where[1],initiated='true',**base)
        elif good:
            paths=[]
            for k,b in rows:
                if k=='PATH':
                    p=dict(PAIR.findall(b))
                    paths.append((p.get('nametype',''),posixpath.join(cwd or '/',plain(p.get('name','')))))
            flags=0
            if name in ('open','openat'):
                flags=int(f.get('a1' if name=='open' else 'a2','0'),16)
            made=[p for t,p in paths if t=='CREATE']
            gone=[p for t,p in paths if t=='DELETE']
            seen=[p for t,p in paths if t=='NORMAL']
            if made or (seen and flags&3):
                yield event('File created/overwritten',name or 'file',targetfilename=(made or seen)[0],**base)
            elif gone:
                yield event('File deletion',name or 'file',targetfilename=gone[0],**base)
            elif seen and name in ('open','openat'):
                yield event('File opened',name,targetfilename=seen[0],**base)
        return
    kind,body=rows[0]
    f=dict(PAIR.findall(body.replace("msg='",' ')))
    image=plain(f.get('exe',''))
    ok=f.get('res','').startswith(('success','1'))
    who=plain(f.get('acct','')) or plain(f.get('id',''))
    if kind=='SYSTEM_BOOT':
        yield event('System start',kind)
    elif kind=='USER_AUTH' and 'PAM:authentication' in body:
        ip=plain(f.get('addr','')).removeprefix('::ffff:')
        if ip:
            e=auth(line,host,time,who,ip,ok,'auditd',serial)
            e['fields'].update(image=image)
            yield e
        elif not ok:
            yield event('Privilege check failed',kind,user=named(body,'UID') or f.get('uid'),targetuser=who,image=image)
    elif kind=='USER_CMD':
        yield event('Sudo command',kind,user=named(body,'UID') or f.get('uid'),image=image,commandline=plain(f.get('cmd','')),
                    processid=f.get('pid'),result='' if ok else 'refused')
    elif kind in ('ADD_USER','DEL_USER') and ok:
        yield event('Account created' if kind=='ADD_USER' else 'Account deleted',kind,targetuser=who,image=image,user=named(body,'UID'))
    elif kind in ('GRP_MGMT','USER_MGMT') and ok and ('add' in body and 'grp=' in body):
        yield event('Group member added',kind,targetuser=who,group=plain(f.get('grp','')),image=image)
    elif kind=='SERVICE_STOP':
        yield event('Service stopped',kind,servicename=f.get('unit',''))
    elif kind=='CONFIG_CHANGE' and re.search(r'op="?remove_rule|audit_enabled=0',body):
        yield event('Audit policy changed',kind,change=' '.join(f'{k}={v}' for k,v in f.items() if k in ('op','key','audit_enabled')))
    elif kind=='ANOM_PROMISCUOUS' and f.get('prom')=='256':
        yield event('Network capture mode',kind,device=f.get('dev',''),user=named(body,'UID') or f.get('uid'))
