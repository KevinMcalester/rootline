# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What only shows when records are put together: weak clues that add up, and activity that moves to another machine."""
import ipaddress, re
from collections import defaultdict
from datetime import datetime
from rules import COMMAND, HIGH, MEDIUM, base
from rules_more import USERDIR

# Long-running system programs start unrelated things, so a story does not continue above them.
TOP=set('services.exe svchost.exe explorer.exe wininit.exe winlogon.exe userinit.exe smss.exe csrss.exe taskeng.exe '
        'taskhostw.exe wmiprvse.exe systemd init launchd cron crond atd sshd sshd-session gnome-shell plasmashell dockerd '
        'containerd-shim containerd-shim-runc-v2 supervisord'.split())

def trees(events):
    """A function that names the process tree, login session or single record an event belongs to."""
    starts,known={},{}
    for e in events.values():
        if e['kind'] in ('Start','Process audit') and e['guid']:
            starts.setdefault((e['host'],e['guid']),e)
    def top(e):
        key=e['host'],e['guid']
        if e['fields'].get('session','4294967295')!='4294967295':
            return e['host'],'session',e['fields']['session']
        if not e['guid'] or e['guid'].startswith('auth:'):
            return e['host'],'event',e['event']
        seen=[]
        while key not in known:
            seen.append(key)
            row=starts.get(key)
            up=(e['host'],row['parent']) if row and row['parent'] else None
            owner=starts.get(up)
            if not owner or up in seen or base(owner['fields'].get('image','')) in TOP:
                known[key]=key
                break
            key=up
        answer=known[key]
        for k in seen:
            known[k]=answer
        return answer
    return top

def seconds(e):
    return datetime.fromisoformat(e['time']).timestamp()

def public(text):
    try:
        ip=ipaddress.ip_address(text)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast

ORDINARY=re.compile(r'\\appdata\\local\\(?:microsoft|google|programs|packages|mozilla)\\|\\programdata\\(?:microsoft|package cache)\\')
RUNS=re.compile(r'\.(?:exe|dll|scr|com|pif|ps1|bat|cmd|vbs|vbe|js|jse|hta|wsf|sys|ocx|lnk|iso|msi)$')
LOOK=set('whoami.exe ipconfig.exe systeminfo.exe tasklist.exe net.exe net1.exe nltest.exe netstat.exe arp.exe route.exe quser.exe qwinsta.exe query.exe nbtstat.exe klist.exe'.split())
LOADERS=set('rundll32.exe regsvr32.exe mshta.exe wscript.exe cscript.exe msbuild.exe installutil.exe regasm.exe regsvcs.exe cmstp.exe odbcconf.exe wmic.exe'.split())

def odd_place(path):
    return bool(re.search(USERDIR,path)) and not ORDINARY.search(path)

def clues(e):
    """Small things about one record. Each of them is ordinary on its own."""
    f=e['fields']
    path=f.get('image','').lower()
    name=base(path)
    kind=e['kind']
    if kind in ('Start','Process audit'):
        cmd=f.get('commandline','')
        parent=base(f.get('parentimage',''))
        if odd_place(path):
            yield 'a program ran from a user or temporary folder'
            if f.get('integritylevel','').lower() in ('high','system'):
                yield 'it had administrator rights'
        if name in COMMAND|LOADERS and len(cmd)>400:
            yield 'a command was very long'
        if name in LOOK:
            yield 'the machine or its accounts were looked up'
        if name in COMMAND and parent in LOADERS:
            yield 'a loader started a command tool'
        if name in LOADERS and re.search(USERDIR,cmd.lower()) and not ORDINARY.search(cmd.lower()):
            yield 'a loader was given something from a user folder'
    elif kind=='Connection' and f.get('initiated','').lower()=='true' and public(f.get('destinationip','')):
        if name in COMMAND|LOADERS:
            yield 'a command tool or loader went to the internet'
        elif odd_place(path):
            yield 'a program in a user folder went to the internet'
        if f.get('destinationport','') not in ('80','443','53','123',''):
            yield 'an uncommon port was used'
    elif kind=='DNS query' and (name in COMMAND|LOADERS or odd_place(path)):
        yield 'a command tool or program in a user folder looked up a site'
    elif kind=='File created/overwritten':
        target=f.get('targetfilename','').lower()
        if RUNS.search(target) and '__psscriptpolicytest' not in target and odd_place(target):
            yield 'something that can run was written to a user folder'
        if re.search(r'\\start menu\\programs\\startup\\|^c:\\windows\\(?:system32\\)?tasks\\',target):
            yield 'something was placed where it starts by itself'
    elif kind=='Library loaded':
        if f.get('signed','').lower()=='false' and odd_place(f.get('imageloaded','').lower()):
            yield 'an unsigned library came from a user folder'
    elif kind=='File deletion':
        target=f.get('targetfilename','').lower()
        if target.endswith('.exe') and odd_place(target) and name in COMMAND:
            yield 'a program was deleted from the command line'
    elif kind=='Process opened':
        if odd_place(path) or name in COMMAND|LOADERS:
            if base(f.get('targetimage',''))=='lsass.exe':
                yield 'the login service was opened'
    elif kind=='Registry value' and odd_place(f.get('details','').lower()):
        if re.search(r'\\run(?:once)?\\|\\services\\|\\winlogon\\|\\inprocserver32',f.get('targetobject','').lower()):
            yield 'a start-up setting points into a user folder'

ENOUGH=5
def added_up(events,hits,top):
    """One lead for a process tree in which many different small things come together."""
    found=defaultdict(dict)
    for e in events.values():
        if not e['guid'] or e['guid'].startswith('auth:') or e['product']=='linux':
            continue
        for c in clues(e):
            found[top(e)].setdefault(c,e['event'])
    strong={top(events[h['evidence'][0]]) for h in hits if h['level']==HIGH}
    for key,names in found.items():
        if len(names)>=ENOUGH and key not in strong:
            order=sorted(names.items(),key=lambda x:(events[x[1]]['time'],x[1]))
            yield dict(rule='RL131',level=MEDIUM,technique='T1059',title='Several small oddities in one process tree',
                       reason='Together: '+', '.join(n for n,_ in order)+'. Each is ordinary alone. Installers can look like this.',
                       check='Find out what the first program was, where it came from and who started it.',evidence=list(dict.fromkeys(n for _,n in order)))

# What shows that a login was used to run something.
REMOTE={'wmiprvse.exe','wsmprovhost.exe','psexesvc.exe','winrshost.exe','mmc.exe'}
def acted(e):
    f=e['fields']
    if e['kind']=='Service installed':
        return 'a service was installed'
    if e['kind']=='Task created':
        return 'a scheduled task was made'
    if e['kind'] in ('Start','Process audit') and base(f.get('parentimage','')) in REMOTE and base(f.get('image','')) not in ('conhost.exe','wmiprvse.exe','werfault.exe'):
        return base(f['image'])+' was started by '+base(f['parentimage'])
    return ''

def addresses(events):
    """Which machine in the case uses which address, as far as its own records tell."""
    votes=defaultdict(lambda:defaultdict(int))
    for e in events.values():
        f=e['fields']
        if e['kind']=='Connection' and e['channel']=='sysmon':
            own=f.get('sourceip') if f.get('initiated','').lower()=='true' else f.get('destinationip')
            if own and not own.startswith(('127.','::1','0.','169.254.','fe80:','224.','239.','ff')):
                votes[own][e['host']]+=1
    # An address that two machines claim proves nothing.
    return {ip:next(iter(hosts)) for ip,hosts in votes.items() if len(hosts)==1}

def origin(e,where,hosts):
    """The machine in the case a login came from, or ''."""
    f=e['fields']
    found=where.get(f.get('sourceip',''))
    if not found:
        name=(f.get('workstationname') or '').strip('\\').lower()
        same=[h for h in hosts if name and h.split('.')[0]==name]
        found=same[0] if len(same)==1 else ''
    return found if found!=e['host'] else ''

def moves(events):
    """Remote logins between machines of the case: (login, from, what it was used for)."""
    hosts={e['host'] for e in events.values()}
    if len(hosts)<2:
        return
    where=addresses(events)
    logins=[]
    after=defaultdict(list)
    for e in events.values():
        if e['kind'] in ('Login accepted','Remote desktop login') and e['fields'].get('logontype','10') in ('3','10','ssh'):
            who=(e['fields'].get('targetusername') or e['fields'].get('user') or '').lower()
            source=origin(e,where,hosts) if who and not who.endswith('$') and who not in ('-','anonymous logon') else ''
            if source:
                logins.append((seconds(e),e['event'],e,source,who))
        else:
            what=acted(e)
            if what:
                after[e['host']].append((seconds(e),e['event'],e,what))
    for rows in after.values():
        rows.sort(key=lambda r:r[:2])
    for t,_,e,source,who in sorted(logins,key=lambda r:r[:2]):
        yield e,source,who,[(r[2],r[3]) for r in after[e['host']] if 0<=r[0]-t<=120]

def moved(events):
    """A lead for each pair of machines where a login was followed by something being started."""
    used_logins=[m for m in moves(events) if m[3]]
    if not used_logins:
        return
    own,out=defaultdict(set),defaultdict(list)
    for ip,host in addresses(events).items():
        own[host].add(ip)
    for c in events.values():
        if c['kind']=='Connection' and c['fields'].get('destinationport') in ('22','135','139','445','3389','5985','5986'):
            out[c['host']].append((seconds(c),c))
    seen={}
    for e,source,who,used in used_logins:
        t,target=seconds(e),e['host']
        # The connection that belongs to it joins the two halves of the story.
        calls=[c for at,c in out[source] if abs(at-t)<=30 and (c['fields'].get('destinationip') in own[target]
               or c['fields'].get('destinationhostname','').lower().split('.')[0]==target.split('.')[0])]
        rows=[*(c['event'] for c in calls[:1]),e['event'],*(u['event'] for u,_ in used[:20])]
        first=seen.setdefault((source,target,who),dict(rule='RL132',level=HIGH,technique='T1021',title='Activity moved from one machine to another',
                       reason=f'{who} logged in to {target} from {source}, and within two minutes {used[0][1]}. Administrators and management tools do this too.',
                       check=f'Ask the account owner. Look at what happened on {source} just before.',evidence=[]))
        first['evidence']+=[n for n in rows if n not in first['evidence']]
    yield from seen.values()
