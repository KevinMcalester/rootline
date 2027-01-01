# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Linux system logs (auth.log, syslog, secure, journal JSON) and web server access logs."""
import json, re
from datetime import datetime, timezone
from urllib.parse import unquote
import native

LINE=re.compile(r'^(?:<\d{1,3}>)?(\d{4}-\d\d-\d\d[T ]\S+|[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d) (\S+) ([\w./@-]+)(?:\[(\d+)\])?: (.*)$')
PROGRAMS={'sudo','su','useradd','adduser','usermod','userdel','gpasswd','groupadd','passwd','chpasswd','CRON','cron','crond','crontab','kernel','rsyslogd','systemd','auditd'}

def message(prog,msg):
    """(kind, fields) for one line, or None. Only forms these programs are known to write."""
    if prog=='sudo':
        m=re.match(r'^\s*(\S+) : (.*?)TTY=(\S+) ; PWD=(.*?) ; USER=(\S+) ;(?: GROUP=\S+ ;)?(?: TSID=\S+ ;)?(?: ENV=.*? ;)? COMMAND=(.*)$',msg)
        if not m:
            return None
        user,note,tty,cwd,target,cmd=m.groups()
        f=dict(user=user,targetuser=target,terminal=tty,currentdirectory=cwd,commandline=cmd,image='sudo')
        if note.strip(' ;'):
            return 'Privilege check failed',{**f,'note':note.strip(' ;')}
        return 'Sudo command',f
    if prog=='su':
        m=re.match(r'^(FAILED SU )?\(to (\S+)\) (\S+) on (\S+)',msg) or re.match(r'^(FAILED )?su for (\S+) by (\S+)()',msg,re.I)
        if m:
            return 'Privilege check failed' if m[1] else 'Account switched',dict(user=m[3],targetuser=m[2],terminal=m[4],image='su')
    if prog in ('useradd','adduser'):
        m=re.match(r'^new user: name=([^,]+), UID=(\d+).*?(?:shell=([^,]+))?(?:,|$)',msg)
        if m:
            return 'Account created',dict(targetuser=m[1],uid=m[2],image=prog)
    if prog in ('usermod','useradd','gpasswd'):
        m=re.match(r"^add '([^']+)' to group '([^']+)'",msg) or re.match(r'^(?:user|member) (\S+) added by \S+ to group (\S+)',msg)
        if m:
            return 'Group member added',dict(targetuser=m[1],group=m[2],image=prog)
    if prog=='userdel':
        m=re.match(r"^delete user '([^']+)'",msg)
        if m:
            return 'Account deleted',dict(targetuser=m[1],image=prog)
    if prog in ('passwd','chpasswd'):
        m=re.match(r'^pam_unix\((?:passwd|chpasswd):chauthtok\): password changed for (\S+)',msg)
        if m:
            return 'Password reset',dict(targetuser=m[1],image=prog)
    if prog in ('CRON','cron','crond'):
        m=re.match(r'^\((\S+)\) CMD \((.*)\)$',msg)
        if m:
            return 'Scheduled command',dict(user=m[1],commandline=m[2].strip(),image='cron')
    if prog=='crontab':
        m=re.match(r'^\((\S+)\) (REPLACE|DELETE) \((\S+)\)',msg)
        if m:
            return 'Task updated' if m[2]=='REPLACE' else 'Task deleted',dict(user=m[1],targetuser=m[3],taskname='crontab of '+m[3],image='crontab')
    if prog=='kernel':
        msg=re.sub(r'^\[ *\d+\.\d+\] ','',msg)
        m=re.match(r'^(?:device )?(\S+?):? entered promiscuous mode',msg)
        if m:
            return 'Network capture mode',dict(device=m[1],image='kernel')
        m=re.match(r'^usb (\S+): New USB device found, idVendor=(\w+), idProduct=(\w+)',msg)
        if m:
            return 'Device connected',dict(deviceid=f'{m[2]}:{m[3]}',image='kernel')
        m=re.match(r'^(\S+): module verification failed|^(\S+): loading out-of-tree module',msg)
        if m:
            return 'Driver loaded',dict(imageloaded=m[1] or m[2],signed='false',image='kernel')
        m=re.match(r'^([^\[\]]+)\[(\d+)\]: segfault at',msg)
        if m:
            return 'Program crashed',dict(image=m[1],processid=m[2])
    if prog in ('rsyslogd','auditd') and re.search(r'exiting on signal|The audit daemon is exiting',msg):
        return 'Service stopped',dict(servicename=prog,image=prog)

def classic(date,year,offset):
    if date[:1].isdigit():
        t=datetime.fromisoformat(date.replace('Z','+00:00'))
        if not t.tzinfo:
            raise ValueError('Log times without a timezone are not supported')
    elif year and offset is not None:
        t=datetime.strptime(f'{year} {date} {offset}','%Y %b %d %H:%M:%S %z')
    else:
        raise ValueError('For classic syslog supply --year and --offset +0000 using the actual source zone')
    return t.astimezone(timezone.utc).isoformat()

def system(data,year=None,offset=None):
    """Everything but sshd, which native.ssh reads."""
    events={}
    for n,line in enumerate(data.splitlines(),1):
        if line.lstrip().startswith('{'):
            obj=native.journal(line)
            if not isinstance(obj,dict):
                continue
            # A kernel line has no program name. Everything else must carry the one journald recorded itself.
            prog='kernel' if obj.get('_TRANSPORT')=='kernel' else obj.get('_COMM')
            msg,host,pid=obj.get('MESSAGE',''),obj.get('_HOSTNAME',''),str(obj.get('_PID',''))
            if prog not in PROGRAMS or not isinstance(msg,str) or not host or not obj.get('__REALTIME_TIMESTAMP'):
                continue
            t=None
        else:
            m=LINE.match(line)
            if not m or m[3].split('/')[-1] not in PROGRAMS:
                continue
            date,host,prog,pid,msg=m.groups()
            prog=prog.split('/')[-1]
        found=message(prog,msg)
        if not found:
            continue
        t=native.stamp(int(obj['__REALTIME_TIMESTAMP'])/1e6) if line.lstrip().startswith('{') else classic(date,year,offset)
        kind,fields=found
        events[n]=dict(event=n,id='syslog',record=str(n),host=host.lower(),time=t,kind=kind,guid='',parent='',product='linux',
                       channel='syslog',fields={**{k:v for k,v in fields.items() if v},**({'processid':pid} if pid and 'processid' not in fields else {})})
    return events

def read(data,year=None,offset=None):
    """sshd and the other programs of one system log together."""
    try:
        events,_=native.ssh(data,year,offset)
    except ValueError as err:
        if 'No supported SSH' not in str(err):
            raise
        events={}
    events.update(system(data,year,offset))
    if not events:
        raise ValueError('No supported login, sudo, account, cron or kernel messages')
    events=dict(sorted(events.items()))
    return events,len(data.splitlines())-len(events)

# Web servers

WEB=re.compile(r'^(?:(?P<vhost>[\w.-]+(?::\d+)?) )?(?P<src>[\da-fA-F:.]+) \S+ (?P<user>\S+) \[(?P<when>\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] '
               r'"(?P<req>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\d+|-)(?: "(?P<ref>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)")?')
def is_web(data):
    head=data[:20000].splitlines()[:20]
    return any(WEB.match(s) for s in head) or any(s.startswith('#Fields:') and 'cs-uri-stem' in s for s in head)

def request(n,host,time,src,user,method,url,status,size,referer,agent,server=''):
    fields=dict(sourceip=src.removeprefix('::ffff:'),user=user,method=method,url=url,page=unquote(url.split('?')[0],errors='backslashreplace'),
                status=status,bytes=size,referer=referer,useragent=agent,server=server)
    return dict(event=n,id='web',record=str(n),host=host.lower(),time=time,kind='Web request',guid='',parent='',product='web',
                channel='web',fields={k:v for k,v in fields.items() if v not in ('','-',None)})

def web(data,host):
    events={}
    names=[]
    total=0
    for n,line in enumerate(data.splitlines(),1):
        total=n
        if line.startswith('#'):
            if line.startswith('#Fields:'):
                names=line.split()[1:]
            continue
        if names:
            parts=line.split(' ')
            if len(parts)!=len(names):
                continue
            f=dict(zip(names,parts))
            try:
                # IIS writes UTC.
                t=datetime.fromisoformat(f"{f['date']}T{f['time']}+00:00").isoformat()
            except (KeyError,ValueError):
                continue
            q=f.get('cs-uri-query','-')
            events[n]=request(n,f.get('s-computername',host),t,f.get('c-ip',''),f.get('cs-username','-'),f.get('cs-method',''),
                              f.get('cs-uri-stem','')+('?'+q if q!='-' else ''),f.get('sc-status',''),f.get('sc-bytes',''),f.get('cs(Referer)',''),
                              f.get('cs(User-Agent)','').replace('+',' '),f.get('s-ip',''))
            continue
        m=WEB.match(line)
        if not m:
            continue
        try:
            t=datetime.strptime(m['when'],'%d/%b/%Y:%H:%M:%S %z').astimezone(timezone.utc).isoformat()
        except ValueError:
            continue
        req=m['req'].split(' ')
        method,url=(req[0],' '.join(req[1:-1]) if len(req)>2 else req[1]) if len(req)>1 else ('',m['req'])
        events[n]=request(n,host,t,m['src'],m['user'],method,url,m['status'],m['size'],m['ref'],m['agent'],m['vhost'] or '')
    if not events:
        raise ValueError('No readable web requests')
    return events,total-len(events)
