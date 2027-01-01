# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ready-made searches. A hunt lists things worth reading. It does not say that they are bad."""
import ipaddress, math, re, statistics
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
import query
from query import Table

START='kind=Start,"Process audit"'
REMOTE=('anydesk.exe,teamviewer*.exe,screenconnect*.exe,rustdesk*.exe,ateraagent.exe,splashtop*.exe,srservice.exe,meshagent*.exe,'
        'ultraviewer*.exe,supremo*.exe,logmein*.exe,client32.exe,dwagent.exe,dwagsvc.exe,tacticalrmm.exe,aa_v3.exe,radmin*.exe,vncserver*.exe,'
        'winvnc*.exe,tvnserver.exe,remoteutilities*.exe,rutserv.exe,pcmonitorsrv.exe,level*.exe,gotohttp*.exe,quickassist.exe,anydesk,teamviewerd,rustdesk')
BUILTIN=('certutil.exe,bitsadmin.exe,mshta.exe,regsvr32.exe,rundll32.exe,wmic.exe,msbuild.exe,installutil.exe,cmstp.exe,forfiles.exe,odbcconf.exe,'
         'regasm.exe,regsvcs.exe,msiexec.exe,wscript.exe,cscript.exe,hh.exe,pcalua.exe,schtasks.exe,at.exe,sc.exe,netsh.exe,nltest.exe,'
         'curl,wget,nc,ncat,socat,python,python3,perl,base64,xxd,openssl')
HUNTS={}

def hunt(name,title,look,search=None):
    def add(fn):
        HUNTS[name]=dict(title=title,look=look,search=search,fn=fn)
        return fn
    return add(None) if search else add

hunt('programs','Programs that started least often',
     'One-off programs in odd folders deserve a look. Common ones sink to the bottom.',START+' | rare name,folder')
hunt('pairs','Rarest parent and child programs',
     'A program started by something that never starts it elsewhere stands out here.',START+' | rare parentname,name')
hunt('long-commands','Longest command lines',
     'Hidden or packed commands tend to be very long.',START+' length>400 | count name,parentname,length')
hunt('built-in-tools','Tools that come with the system and are often misused',
     'Most uses are ordinary. Read the ones with an unusual parent.',START+f' name={BUILTIN} | rare name,parentname,account')
hunt('remote-tools','Remote control software',
     'Ask whether each one is supposed to be there.',START+f' name={REMOTE} | count name,folder,host')
hunt('downloads','Commands that fetch something',
     'Compare the addresses with what the person was doing.',
     START+r',"Script text","Script command","Sudo command" cmd~"(?:curl|wget|iwr|irm|invoke-webrequest|downloadstring|downloadfile|start-bitstransfer|certutil|bitsadmin).{0,200}(?:https?|ftp)://" | count host,name,account')
hunt('startup','Everything that starts by itself',
     'Services, tasks, start-up keys, WMI and cron entries that were added or changed.',
     r'kind="Service installed","Service changed","Task created","Task updated","WMI consumer","WMI binding" or '
     r'kind="Registry value" reg~"\\run(?:once|services)?\\|\\winlogon\\|image file execution|\\services\\[^\\]+\\(?:imagepath|parameters\\servicedll)$|inprocserver32" or '
     r'kind="File created/overwritten" file~"\\start menu\\programs\\startup\\|\\system32\\tasks\\|^/etc/(?:cron|systemd/system|init\.d|rc\.local|ld\.so\.preload)|authorized_keys|/spool/cron/" '
     '| rare kind,name,reg,file,service,task')
hunt('logins','Who logged in, from where and how',
     'Look for accounts used from addresses they do not normally use. Type 3 is network, 10 is remote desktop.',
     'kind="Login accepted","Remote desktop login" | count account,src,logontype,host')
hunt('failed-logins','Failed logins by source',
     'Many accounts from one source is worse than many tries on one account.',
     'kind="Login failed","Kerberos failure","Privilege check failed" | count src,account,host')
hunt('outside','Programs that talked to the internet',
     'Command tools and programs from user folders should rarely appear.','kind=Connection dst=public | rare name,dst,port')
hunt('ports','Uncommon destination ports','Web, mail and name lookups are left out.',
     'kind=Connection not port=80,443,53,25,123,135,139,389,445,587,993,5353,1900,3702 | rare port,name,dst')
hunt('lookups','Rarest sites looked up','New or odd names appear first. Advertising networks add noise.','kind="DNS query" | rare site,name')
hunt('accounts','Changes to accounts and groups','Match each one with a request.',
     'kind="Account created","Account deleted","Account changed","Account enabled","Account disabled","Account renamed","Account locked","Password reset","Group member added","Group member removed","Computer created","Right assigned" | count kind,account,targetusername,host')
hunt('borrowed-logins','Other credentials used from a running session','Run as, mapped drives and remote tools cause these.',
     'kind="Explicit credentials" | rare user,targetusername,targetservername,name')
hunt('devices','USB and other devices plugged in','Match new storage with the person at the desk.','kind="Device connected" | count host,devicedescription,deviceid')
hunt('deleted','Files removed, by program','Scripts and programs from user folders deserve a look.','kind="File deletion" | rare name,ext')
hunt('crashes','Programs and services that crashed','A crash right before a strange process start can be an attack that worked.',
     'kind="Program crashed","Service crashed" | count name,service,host')
hunt('web-errors','Addresses that caused most web errors','Scanners produce hundreds of them.','kind="Web request" status>=400 | distinct url by src')
hunt('web-pages','Web pages requested least, that answered','A page only one address ever asked for may be a planted one.',
     r'kind="Web request" status<400 url~"\.(?:php|aspx?|ashx|jspx?|cgi|pl)(?:\?|$)" | rare page,src,method')

def seconds(e):
    return datetime.fromisoformat(e['time']).timestamp()

def rhythm(times):
    """(middle gap, spread as a part of it) of sorted times. A low spread means a steady beat."""
    gaps=[b-a for a,b in zip(times,times[1:]) if b-a>=1]
    if len(gaps)<5:
        return None
    mid=statistics.median(gaps)
    # Three out of four gaps have to fit. The middle one alone would call bursts with pauses steady.
    return mid,sorted(abs(g-mid) for g in gaps)[len(gaps)*3//4]/mid

def steady(events,least=8):
    """Programs that contact the same place again and again with even gaps."""
    groups=defaultdict(list)
    for e in events:
        f=e['fields']
        if e['kind']=='Connection' and f.get('initiated','true').lower()!='false':
            where=f.get('destinationip','')
            if where and not where.startswith(('127.','::1','0.','224.','239.','ff0')):
                groups[e['host'],f.get('image',''),where,f.get('destinationport','')].append(e)
        elif e['kind']=='DNS query' and f.get('queryname'):
            groups[e['host'],f.get('image',''),f['queryname'].lower(),'lookup'].append(e)
    out=[]
    for (host,image,where,port),es in groups.items():
        if len(es)<least:
            continue
        es.sort(key=lambda e:e['time'])
        beat=rhythm([seconds(e) for e in es])
        if beat and beat[0]>=5 and beat[1]<=.2:
            out.append(([host,query.last(image),where,port,f'{beat[0]:.0f}s',f'{beat[1]*100:.0f}%'],es,len(es),beat))
    return sorted(out,key=lambda r:(r[3][1],-r[2]))

@hunt('beacons','Steady contact with the same place',
      'Programs that call out on a clock. Updaters and monitoring do it too. Spread near 0% means almost exact gaps.')
def _(case,rows):
    return Table(['host','name','where','port','every','spread'],[r[:3] for r in steady(rows)])

@hunt('silence','Longest stretches without records, per log',
      'Nights and switched-off computers are normal. A gap in one log while others go on is not.')
def _(case,rows):
    found=query.quiet(rows,timedelta(minutes=30))
    logs=defaultdict(list)
    for e in rows:
        logs[e['host']].append((e['time'],e['channel']))
    for v in logs.values():
        v.sort()
    import bisect
    out=[]
    for shown,es,n in found.rows:
        every=logs[shown[0]]
        a,b=bisect.bisect_right(every,(es[0]['time'],'~')),bisect.bisect_left(every,(es[1]['time'],''))
        others=Counter(x[1] for x in every[a:b] if x[1]!=shown[1])
        out.append((shown+[', '.join(f'{k} {v}' for k,v in others.most_common(3)) or 'nothing'],es,n))
    out.sort(key=lambda r:(r[0][-1]=='nothing',-r[2]))
    return Table(['host','log','last record','next record','quiet for','other logs meanwhile'],out)

@hunt('clock','Times that do not fit their order',
      'Records are numbered as they are written. If the number goes up while the time goes back, the clock was changed or records were edited.')
def _(case,rows):
    groups=defaultdict(list)
    for e in rows:
        if str(e['record']).isdigit() and e['channel'] not in ('sshd','syslog','web','auditd'):
            groups[e['host'],e['channel'],e.get('source',0)].append(e)
    out=[]
    for (host,log,_),es in groups.items():
        es.sort(key=lambda e:int(e['record']))
        for a,b in zip(es,es[1:]):
            back=seconds(a)-seconds(b)
            # A few seconds of disorder is how busy systems write.
            if back>=60:
                out.append(([host,log,a['time'][:19],b['time'][:19],str(timedelta(seconds=int(back)))],[a,b],int(back)))
    for e in rows:
        if e['kind']=='Clock changed':
            f=e['fields']
            out.append(([e['host'],'clock record',f.get('oldtime','')[:19],f.get('newtime','')[:19],query.last(f.get('image','')) or '-'],[e],int(f.get('moved','0'))))
    return Table(['host','log','time before','time after','back by / changed by'],[r for r in sorted(out,key=lambda r:-r[2]) if r[2]>=60])

@hunt('movement','Logins from one machine to another, in order',
      'Read it as a path. An account that hops through several machines in a short time deserves a look.')
def _(case,rows):
    seen={}
    for e in sorted(rows,key=lambda e:e['time']):
        f=e['fields']
        if e['kind'] not in ('Login accepted','Remote desktop login') or f.get('logontype','10') not in ('3','10','ssh'):
            continue
        source,user=case.value(e,'src') or f.get('workstationname',''),case.value(e,'account')
        if source in ('','-','127.0.0.1','::1') or user.endswith('$') or user.lower() in ('','-','anonymous logon'):
            continue
        seen.setdefault((source,e['host'],user.lower()),([e['time'][:19],source,e['host'],user],[]))[1].append(e)
    return Table(['first seen','from','to','account'],[(v,es,len(es)) for v,es in seen.values()])

@hunt('odd-hours','Logins at night or at the weekend',
      'Before 6, after 22, Saturday and Sunday. Set the local zone with --zone, or the hours are in UTC.')
def _(case,rows):
    def odd(e):
        t=case.local(e)
        return t.hour<6 or t.hour>=22 or t.weekday()>4
    found=[e for e in rows if e['kind'] in ('Login accepted','Remote desktop login') and e['fields'].get('logontype','10') in ('2','3','7','10','11','ssh')
           and not case.value(e,'account').endswith('$') and odd(e)]
    return query.group(case,found,['account','src','logontype','day','hour'])

def mixed(name):
    """Rough measure of how random a name looks: uneven letters, digits in between, few vowels."""
    s=re.sub(r'[^a-z0-9]','',name.lower())
    if len(s)<8:
        return 0
    counts=Counter(s)
    spread=-sum(c/len(s)*math.log2(c/len(s)) for c in counts.values())/math.log2(len(s))
    letters=re.sub(r'\d','',s)
    vowels=sum(c in 'aeiouy' for c in letters)/max(1,len(letters))
    switches=sum(a.isdigit()!=b.isdigit() for a,b in zip(s,s[1:]))/len(s)
    runs=max((len(r) for r in re.findall(r'[bcdfghjklmnpqrstvwxz]+',s)),default=0)
    return spread*.4+max(0,.35-vowels)*1.2+switches*.8+max(0,runs-3)*.08

@hunt('random-names','Programs, services and tasks with random-looking names',
      'Generated names are a common habit of automated tools. Some installers do it too.')
def _(case,rows):
    seen={}
    for e in rows:
        f=e['fields']
        names={'Start':f.get('image',''),'Process audit':f.get('image',''),'Service installed':f.get('servicename',''),
               'Task created':f.get('taskname',''),'File created/overwritten':f.get('targetfilename','') if re.search(r'\.(?:exe|dll|sys|ps1|bat)$',f.get('targetfilename',''),re.I) else ''}
        full=names.get(e['kind'],'')
        name=re.sub(r'\.\w{2,4}$','',query.last(full))
        if full and not re.search(r'\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-',full):
            score=mixed(name)
            if score>=.62:
                seen.setdefault((e['host'],full.lower()),([e['host'],e['kind'],full,f'{score:.2f}'],[]))[1].append(e)
    return Table(['host','kind','name','score'],sorted(((v,es,len(es)) for v,es in seen.values()),key=lambda r:-float(r[0][3])))

@hunt('name-tunnels','Sites with many long, different names under them',
      'Data can be carried out inside name lookups. Content networks look similar.')
def _(case,rows):
    groups=defaultdict(list)
    for e in rows:
        if e['kind']=='DNS query' and e['fields'].get('queryname'):
            groups[query.site(e['fields']['queryname'])].append(e)
    out=[]
    for name,es in groups.items():
        under={e['fields']['queryname'].lower()[:-len(name)-1] for e in es}-{''}
        long=sum(map(len,under))/max(1,len(under))
        if len(under)>=10 and long>=20 and not name.endswith('in-addr.arpa') and not name.endswith('ip6.arpa'):
            out.append(([name,f'{long:.0f}',query.last(es[0]['fields'].get('image',''))],es,len(under)))
    return Table(['site','average length','program'],sorted(out,key=lambda r:-r[2]))

@hunt('new-programs','Programs first seen in the last tenth of the log',
      'If the trouble began recently, what caused it is often new. Needs a log that covers several days.')
def _(case,rows):
    starts=sorted((e for e in rows if e['kind'] in ('Start','Process audit') and e['fields'].get('image')),key=lambda e:e['time'])
    if not starts:
        return Table(['first seen','host','path','parent'],[])
    a,b=seconds(starts[0]),seconds(starts[-1])
    first={}
    for e in starts:
        first.setdefault((e['host'],e['fields']['image'].lower()),[]).append(e)
    return Table(['first seen','host','path','parent'],[([es[0]['time'][:19],es[0]['host'],es[0]['fields']['image'],query.last(es[0]['fields'].get('parentimage',''))],es,len(es))
                 for es in first.values() if b>a and seconds(es[0])>=b-(b-a)/10])

def run(case,name,rows=None):
    h=HUNTS.get(name.lower())
    if not h:
        import difflib
        near=difflib.get_close_matches(name.lower(),HUNTS,3,.5)
        raise ValueError(f'No hunt called "{name}".'+(' Did you mean '+', '.join(near)+'?' if near else ' See the list with --hunts'))
    rows=list(case.events.values()) if rows is None else rows
    if h['fn']:
        return h['fn'](case,rows)
    # A field nobody logged simply finds nothing here.
    spare=set(re.findall(r'\b(targetusername|targetservername|devicedescription|deviceid|logontype|status|url|page|method|user)\b',h['search']))-case.names
    case.names|=spare
    try:
        return query.run(case,h['search'],rows)[0]
    finally:
        case.names-=spare

# Lists of known bad addresses, names and hashes

HASH=re.compile(r'(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])')
ADDRESS=re.compile(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)|(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])')
DOMAIN=re.compile(r'(?<![\w.-])(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}(?![\w-])')

class Indicators:
    """One entry per line: address, network, name, hash or file name. Text after a comma or # is a note."""
    def __init__(self,path):
        self.exact,self.nets,self.files={},[],{}
        skipped=0
        for line in Path(path).read_text(encoding='utf-8-sig',errors='replace').splitlines():
            line=line.strip()
            if not line or line[0]=='#':
                continue
            m=re.match(r'"?([^,;#"\t]+)"?\s*[,;#\t]?\s*(.*)$',line)
            if not m:
                skipped+=1
                continue
            note=m[2].strip(' "')[:120]
            # Reports write addresses as hxxp://1.2.3[.]4 so nobody opens them by accident.
            v=re.sub(r'\[(?:\.|dot)\]|\((?:\.|dot)\)','.',m[1].strip().lower()).replace('[:]',':')
            v=re.sub(r'^h(?:xx|tt)ps?://','',v)
            bare=v.split('/')[0]
            try:
                if '/' in v and re.fullmatch(r'[\da-f.:]+/\d{1,3}',v):
                    self.nets.append((ipaddress.ip_network(v,strict=False),note))
                    continue
                self.exact[str(ipaddress.ip_address(re.sub(r'^([\d.]+):\d+$',r'\1',bare)))]=note
                continue
            except ValueError:
                pass
            if HASH.fullmatch(v):
                self.exact[v]=note
            elif re.search(r'\.(?:exe|dll|sys|ps1|bat|cmd|vbs|js|hta|scr|lnk|elf|sh|bin|dat|zip|iso|msi|docm|xlsm)$',bare) and '/' not in v:
                self.files[query.last(v)]=note
            elif DOMAIN.fullmatch(bare):
                self.exact[bare]=note
            else:
                skipped+=1
        self.skipped=skipped
        if not len(self):
            raise ValueError('No usable entries in the indicator list')
    def __len__(self):
        return len(self.exact)+len(self.nets)+len(self.files)
    def matches(self,e):
        text='\n'.join(str(v) for v in e['fields'].values()).lower()
        found={}
        for x in {*HASH.findall(text)}:
            if x in self.exact:
                found[x]=self.exact[x]
        if self.nets or any(':' in k or k[:1].isdigit() for k in self.exact):
            for x in {*ADDRESS.findall(text)}:
                try:
                    ip=ipaddress.ip_address(x)
                except ValueError:
                    continue
                if str(ip) in self.exact:
                    found[str(ip)]=self.exact[str(ip)]
                for net,note in self.nets:
                    if ip.version==net.version and ip in net:
                        found[str(net)]=note
        for x in {*DOMAIN.findall(text)}:
            parts=x.split('.')
            for i in range(len(parts)-1):
                up='.'.join(parts[i:])
                if up in self.exact:
                    found[up]=self.exact[up]
        if self.files:
            for x in {*re.findall(r'[^\\/\s"\'|<>]+\.\w{2,4}',text)}:
                if x in self.files:
                    found[x]=self.files[x]
        return found
    def leads(self,events):
        hits=defaultdict(list)
        for e in events.values():
            for value,note in self.matches(e).items():
                hits[e['host'],value,note].append(e['event'])
        return [dict(rule='RL70',level='high',technique='',title='Entry from your indicator list seen',
                     reason=f'{value} is on the list'+(f' ({note})' if note else '')+f'. Seen {len(ns)} {"time" if len(ns)==1 else "times"} on {host}.',
                     check='Check how old the entry is. Shared addresses change owners, and lists contain mistakes.',evidence=ns)
                for (host,value,note),ns in hits.items()]
