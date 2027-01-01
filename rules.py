# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Built-in checks. Each one says why it fired and what to look at next. None is a verdict."""
import re
from collections import defaultdict
from datetime import datetime

HIGH,MEDIUM,LOW='high','medium','low'
SPACE=re.compile(r'\s+')

def base(path):
    return re.split(r'[\\/]',path)[-1].lower()

class View:
    """Lower-cased fields of one record, worked out once."""
    __slots__=('e','f','kind','path','name','parent','cmd','win','text')
    def __init__(self,e):
        f=self.f=e['fields']
        self.e,self.kind=e,e['kind']
        self.path=f.get('image','').lower()
        self.name=base(self.path)
        self.parent=base(f.get('parentimage',''))
        # Carets and empty quotes are often used to break up words in cmd.exe.
        self.cmd=SPACE.sub(' ',f.get('commandline','').lower().replace('^','').replace('""',''))[:8000]
        self.text=None
        self.win=e['product']=='windows'
    def script(self):
        # Very long lines are cut into pieces so no pattern can be made to run for minutes.
        if self.text is None:
            raw=self.cmd or (self.f.get('scriptblocktext') or self.f.get('payload') or '').lower()[:50000]
            self.text='\n'.join(line[i:i+600] for line in raw.splitlines() for i in range(0,len(line),500))
        return self.text
    def get(self,key):
        return self.f.get(key,'')

START={'Start','Process audit'}
FILE={'File created/overwritten'}
REG={'Registry value','Registry rename'}
SCRIPT={'Script text','Script command'}
ENGINE={'Script engine started'}
SERVICE={'Service installed'}
RULES=[]

def rule(ident,level,technique,title,why,check,kinds):
    def add(fn):
        RULES.append(dict(id=ident,level=level,technique=technique,title=title,why=why,check=check,kinds=kinds,test=fn))
        return fn
    return add

def rx(s):
    return re.compile(s,re.I).search

SHELLS=set('cmd.exe powershell.exe pwsh.exe wscript.exe cscript.exe mshta.exe rundll32.exe regsvr32.exe certutil.exe '
           'bitsadmin.exe wmic.exe msbuild.exe installutil.exe hh.exe schtasks.exe'.split())
OFFICE=set('winword.exe excel.exe powerpnt.exe outlook.exe onenote.exe msaccess.exe mspub.exe visio.exe eqnedt32.exe '
           'acrord32.exe acrobat.exe wordpad.exe'.split())
WEB=set('w3wp.exe httpd.exe nginx.exe php-cgi.exe php.exe tomcat.exe tomcat8.exe tomcat9.exe sqlservr.exe mysqld.exe '
        'umworkerprocess.exe apache2 httpd nginx php-fpm lighttpd mysqld postgres'.split())
UNIXSHELLS=set('sh bash dash zsh ksh python python3 perl nc ncat socat curl wget whoami id'.split())

# Windows programs

@rule('RL10',HIGH,'T1204.002','Office or reader program started a command tool',
      'Documents rarely need to start command or script tools.',
      'Find the document that was open and who sent it. Read the command and what it started.',START)
def _(v): return v.parent in OFFICE and v.name in SHELLS

@rule('RL11',HIGH,'T1505.003','Web or database service started a command tool',
      'A server process started a shell or download tool. Some admin panels do this on purpose.',
      'Compare the time with the web access log and look for recently changed files in the site folder.',START)
def _(v): return v.parent in WEB and v.name in SHELLS|UNIXSHELLS

ENCODED=rx(r'\s[-/](?:e|ec|en|enc|enco|encod|encode|encoded\w*)\s+[\'"]?[a-z0-9+/]{24,}')
@rule('RL12',MEDIUM,'T1059.001','PowerShell ran an encoded command',
      'The command text was hidden with encoding. Some management software also does this.',
      'Decode the text (base64, UTF-16) and read it before deciding.',START|ENGINE)
def _(v): return 'powershell' in v.cmd+v.name and ENCODED(v.cmd)

FETCH=re.compile(r'downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|start-bitstransfer|net\.webclient|xmlhttp|winhttprequest',re.I)
RUN=rx(r'\biex\b|invoke-expression|start-process|reflection\.assembly|scriptblock\]::create|shellexecute|\.exec\(')
@rule('RL13',HIGH,'T1059.001','Script downloaded content and ran it',
      'The same script text fetches something and executes it. Some installers use this form.',
      'Check the address it contacted and whether anyone meant to install software.',START|ENGINE|SCRIPT)
def _(v):
    s=v.cmd if v.kind in START|ENGINE else v.get('scriptblocktext') or v.get('payload')
    # Library files mention both far apart, so the two must sit close together.
    return len(s)<20000 and any(RUN(s[max(0,m.start()-300):m.end()+300]) for m in FETCH.finditer(s))

@rule('RL14',HIGH,'T1218','Windows tool used to fetch or run remote content',
      'A program that ships with Windows was given a web address or script it does not normally need.',
      'Look up the address and check what file or process appeared right after.',START)
def _(v):
    c=v.cmd
    n=base(v.get('originalfilename')).removesuffix('.mui') or v.name
    return (re.search(r'/i:\S*https?://',c)
        or n=='certutil.exe' and re.search(r'urlcache|verifyctl.*http|[-/]ping',c)
        or n=='bitsadmin.exe' and re.search(r'/(?:transfer|addfile|setnotifycmdline)',c)
        or n=='mshta.exe' and re.search(r'https?:|javascript:|vbscript:|\\\\',c)
        or n=='regsvr32.exe' and re.search(r'scrobj|/i:\S*(?:http|\\\\)',c)
        or n=='rundll32.exe' and re.search(r'javascript:|url\.dll|advpack|zipfldr|pcwutl|shdocvw|mshtml|\\\\[\w.]+@',c)
        or n=='msiexec.exe' and re.search(r'[/-](?:i|q\w*|y|z)\b.*https?:',c)
        or n=='wmic.exe' and re.search(r'/?format:\s*[\'"]?(?:https?:|\\\\|\S+\.xsl)',c)
        or n=='cmstp.exe' and re.search(r'/(?:s|au|ni)\b',c)
        or n in ('msxsl.exe','odbcconf.exe') and c
        or n in ('installutil.exe','regasm.exe','regsvcs.exe') and re.search(r'/u\b|/logfile=|users|temp|programdata',c)
        or n in ('forfiles.exe','pcalua.exe','scriptrunner.exe') and re.search(r'/c |-a |-appvscript',c))

@rule('RL15',HIGH,'T1490','Recovery copies removed or recovery disabled',
      'Removing restore points makes damage harder to undo. Disk cleanup scripts sometimes do it too.',
      'Act quickly: check whether files are being changed in bulk and protect the backups.',START|SCRIPT)
def _(v): return re.search(r'vssadmin\S* (?:delete|resize) shadow|shadowcopy[^|]*delete|win32_shadowcopy.*delete|wbadmin\S* delete|recoveryenabled no|bootstatuspolicy ignoreallfailures',v.script())

@rule('RL16',HIGH,'T1070.001','Event log or history cleared',
      'Records were removed on purpose. Administrators do this occasionally when a log is full.',
      'Ask who did it. Look for copies of the log on a collector or in backups.',START|SCRIPT|{'Log cleared','File deletion'})
def _(v):
    if v.kind=='Log cleared':
        return True
    if v.kind=='File deletion':
        return not v.win and re.search(r'/\.(?:bash|zsh)_history$|^/var/log/(?:auth\.log|secure|audit/audit\.log|wtmp|btmp|syslog)$',v.get('targetfilename'))
    s=v.script()
    return 'function clear-eventlog' not in s and re.search(
        r'wevtutil\S* (?:cl|clear-log)\b|\bclear-eventlog\b|clearlog\(|\bhistory -c\b|\bshred\b.*(?:/var/log|history)|>\s*/var/log/(?:auth|secure|wtmp|syslog)|\brm\b.* /var/log/?\*?(?:$| )',s)

MASKS={0x1010,0x1410,0x1438,0x143a,0x1f0fff,0x1f1fff,0x1f3fff,0x1fffff,0x10,0x50}
TRUSTED=rx(r'^c:\\(?:windows\\(?:system32|syswow64)\\(?:(?:wininit|csrss|services|lsm|svchost|wbem\\wmiprvse|mrt|msiexec|werfault)\.exe)|windows\\sysmon(?:64)?\.exe$|program files|programdata\\microsoft\\windows defender)')
@rule('RL17',HIGH,'T1003','Stored credentials accessed',
      'A program read the memory or files where Windows keeps passwords. Security products do this too.',
      'Confirm which program it was. If it is not known, treat the accounts used on this machine as exposed.',
      START|SCRIPT|FILE|{'Process opened'})
def _(v):
    if v.kind in FILE:
        own=v.path=='c:\\windows\\system32\\lsass.exe' and v.get('targetfilename').lower().endswith('\\ntds.dit')
        return v.win and not own and re.search(r'\\lsass[^\\]*\.dmp$|\\mimilsa\.log$|\\(?:ntds\.dit|sam\.save)$',v.get('targetfilename'),re.I)
    if v.kind=='Process opened':
        try:
            mask=int(v.f.get('grantedaccess','0'),0)
        except ValueError:
            return False
        return base(v.get('targetimage'))=='lsass.exe' and not TRUSTED(v.path) and mask&0x10 and (
            mask in MASKS or mask>=0x100000 or 'UNKNOWN(' in v.get('calltrace'))
    return re.search(r'sekurlsa|lsadump|kerberos::|mimikatz|invoke-mimi|comsvcs(?:\.dll)?\W+(?:minidump|#?-?24)|(?:procdump|-ma |-mm |rdrleakdiag|/fullmemdmp).*lsass|lsass\S*\.dmp|'
                     r'reg(?:\.exe)?"? save "?hk(?:lm|ey_local_machine)\\(?:sam|security|system)|ntds\.dit|ntdsutil.*(?:ifm|ntds)|vaultcmd|cmdkey(?:\.exe)?"? /list|nanodump|minidumpwritedump|pypykatz|\blazagne',v.script())

OWN=set('svchost.exe lsass.exe csrss.exe services.exe smss.exe winlogon.exe wininit.exe spoolsv.exe taskhostw.exe taskhost.exe '
        'dwm.exe lsm.exe conhost.exe dllhost.exe rundll32.exe userinit.exe logonui.exe'.split())
@rule('RL18',HIGH,'T1036.005','System program name in the wrong folder',
      'The name belongs to Windows but the file does not sit where Windows keeps it.',
      'Check the file hash and signature. Do not trust the name.',START)
def _(v): return v.name in OWN and '\\' in v.path and not re.search(r'\\(?:system32|syswow64|winsxs|sysnative|\$windows\.~bt|servicing)\\|^\\systemroot',v.path)

@rule('RL19',LOW,'T1204','Program ran from a shared or temporary folder',
      'These folders are writable by everyone. Installers and updaters use them as well.',
      'Check the signature and where the file came from.',START)
def _(v): return v.win and re.search(r'\\users\\public\\|\\perflogs\\|\\\$recycle\.bin\\|\\windows\\(?:temp|tasks|debug|fonts|help)\\[^\\]+$|\\appdata\\local\\temp\\[^\\]+$|^c:\\(?:programdata|temp|tmp)\\[^\\]+$|\\users\\[^\\]+\\(?:downloads|desktop|music|pictures)\\[^\\]+$',v.path)

ODD=rx(r'%comspec%|\bcmd(?:\.exe)?"? /|powershell|\\\\127\.0\.0\.1|admin\$|\\\\\.\\pipe|mshta|regsvr32|\\users\\|\\temp\\|\\programdata\\[^\\]+$|^%systemroot%\\[a-z]{8}\.exe$|psexesvc|\bpaexec|winexesvc|remcom')
def oddservice(v):
    # For an installed program the folder counts, not the files it is told to use.
    path=re.sub(r'^("c:\\program files[^"]+").*',r'\1',v.get('imagepath'),flags=re.I)
    return ODD(path) or ODD(v.get('servicename'))

@rule('RL20',HIGH,'T1543.003','Service installed with an unusual command',
      'The new service runs a shell, a pipe, a remote share or a program in a user folder.',
      'Check who installed it and whether a remote login came just before.',SERVICE)
def _(v): return oddservice(v)

@rule('RL21',LOW,'T1543.003','New service installed',
      'Software and drivers install services all the time.',
      'Match the time with known software changes.',SERVICE)
def _(v): return not oddservice(v)

@rule('RL22',MEDIUM,'T1053.005','Scheduled task runs a script or user-folder program',
      'A task was created that starts a script tool or something outside the normal program folders.',
      'Open the task, check its author, trigger and action.',START|{'Task created','Task updated'})
def _(v):
    if v.kind in START:
        # An installed program that hands over its own task file is ordinary.
        if '/xml' in v.cmd and '/tr' not in v.cmd and re.search(r'^c:\\program files',v.get('parentimage').lower()):
            return False
        action=v.cmd.split('/tr',1)[-1]
        return v.name in ('schtasks.exe','at.exe') and re.search(r'/create|\\\\.*\d+:\d+',v.cmd) and (
            '/s ' in v.cmd or re.search(r'powershell|cmd|\.vbs|\.js|\.bat|mshta|rundll32|regsvr32|users|temp|programdata|\\\\',action))
    m=re.search(r'<exec>.*?</exec>',(v.get('taskcontent')+v.get('taskcontentnew')).lower(),re.S)
    return m and re.search(r'powershell|cmd(?:\.exe)?<|wscript|cscript|mshta|rundll32|regsvr32|\\users\\|\\temp\\|\\public\\|\\programdata\\[^\\]+<',m[0])

# Accounts and protection

NET=('net.exe','net1.exe')
@rule('RL23',MEDIUM,'T1136','Account created',
      'A new account appeared.',
      'Confirm the request with whoever manages accounts.',{'Account created','Registry value'}|START)
def _(v):
    if v.kind=='Registry value':
        return re.search(r'\\sam\\domains\\account\\users\\names\\[^\\$]+\\',v.get('targetobject'),re.I)
    if v.kind=='Account created':
        return not v.get('targetusername').endswith('$')
    return v.name in NET and re.search(r'\buser\b.*/add',v.cmd) or not v.win and v.name in ('useradd','adduser') and not re.search(r'--system|\s(?:-r|-D|-d)(?:\s|$)|--defaults',v.cmd)

ADMINS=rx(r'^S-1-5-32-(?:544|548|549|551)$|^S-1-5-21-.*-(?:512|518|519|520|526|527)$|^S-1-5-32-578$')
GROUPS=rx(r'^(?:sudo|wheel|root|adm|docker|administrators|domain admins|enterprise admins|schema admins|dnsadmins|key admins|enterprise key admins|group policy creator owners|organization management|exchange windows permissions|exchange trusted subsystem)$')
@rule('RL24',HIGH,'T1098','Account given administrator rights',
      'Membership of a powerful group changed.',
      'Confirm the change and who made it. Check what the account did next.',{'Group member added','Registry value'}|START)
def _(v):
    if v.kind=='Registry value':
        return v.get('targetobject').lower().endswith('\\builtin\\aliases\\00000220\\c')
    if v.kind=='Group member added':
        return ADMINS(v.get('targetsid')) or GROUPS(v.get('group') or v.get('targetusername'))
    return (v.name in NET and re.search(r'group .*admin.*/add',v.cmd)
        or v.name in ('usermod','gpasswd','adduser') and re.search(r'\b(?:sudo|wheel|root|docker)\b',v.cmd.split(' ',1)[-1]))

SENSORS=r'(?:windefend|sense|mpssvc|sysmon|eventlog|msmpeng|wscsvc)'
@rule('RL25',HIGH,'T1562','Protection or logging switched off',
      'Security software, the firewall or logging was turned off or told to ignore something.',
      'Ask who did it and why. Turn it back on and check what happened while it was off.',
      START|SCRIPT|REG|{'Registry object','Protection off','Protection changed','Audit policy changed','Firewall setting changed','Database change'})
def _(v):
    if v.kind=='Firewall setting changed':
        return re.search(r'enable windows firewall|windows defender firewall',v.get('settingtype').lower()) and v.get('settingvalue').lower() in ('no','off')
    if v.kind=='Database change':
        return re.search(r'\b(?:drop|alter) (?:server|database) audit\b(?![^;]*state *= *on)',v.get('message').lower())
    # Windows stops logging when this key exists.
    if re.search(r'\\control\\minint$',v.get('targetobject').lower()):
        return not v.get('eventtype').lower().startswith('delete')
    if v.kind=='Protection off':
        return True
    if v.kind=='Protection changed':
        return re.search(r'exclusions\\(?:paths|extensions|processes)|disablerealtime\w* = 0x1|disableantispyware = 0x1',v.get('new value').lower())
    if v.kind=='Audit policy changed':
        return not v.win or re.search('%%844[89]',v.get('auditpolicychanges')) and '%%8448' in v.get('auditpolicychanges')
    if v.get('targetobject').lower().endswith('\\__pslockdownpolicy'):
        return v.get('eventtype').lower().startswith('delete') or v.get('details').endswith('0)')
    if v.kind=='Registry object':
        return False
    if v.kind in REG:
        name,data=v.get('targetobject').lower(),v.get('details').lower()
        return (re.search(r'\\disable(?:antispyware|antivirus|realtimemonitoring|behaviormonitoring|ioavprotection)$',name) and data.endswith(('1)','1'))
            or 'windows defender\\exclusions\\' in name
            or re.search(r'\\services\\eventlog\\(?:security|system|application)\\file$',name) and not re.search(r'^(?:%systemroot%|c:\\windows)\\system32\\(?:winevt\\logs|config)\\[\w ]+\.evtx?$',data)
            or name.endswith('\\enablefirewall') and data.endswith(('0)','0')))
    s=v.script()
    if v.kind in SCRIPT and 'cmdletbinding' in s and 'function' in s:
        return False
    return re.search(r'set-mppreference.*-(?:disable\w+ (?:\$true|1)|(?:enablecontrolledfolderaccess|enablenetworkprotection|puaprotection|mapsreporting) (?:disabled?|0)\b)|set-netfirewallprofile\b.*-enabled:? *(?:\$?false|0)\b|'
                     r'(?:stop|set)-service\b.*\b'+SENSORS+r'\b|wevtutil\S* (?:sl|set-log) .*/(?:e|enabled|lfn|logfilename):(?!true)|reg(?:\.exe)?"? add .*\\control\\minint\b|add-mppreference.*-exclusion|advfirewall .*state off|firewall set opmode.*disable|'
                     r'(?:sc|net1?|taskkill)(?:\.exe)?"? .*(?:stop|config|delete|/im).*'+SENSORS+r'|auditpol\S* .*(?:/clear|disable)|fltmc\S* unload|amsiinitfailed|amsiutils|'
                     r'\bsetenforce 0\b|\bufw disable\b|auditctl -(?:d|e ?0)\b|iptables (?:-f|--flush)\b|systemctl (?:stop|disable|mask)(?: --now)? \S*(?:auditd|rsyslog|syslog|suricata|falco|clamav|apparmor|ufw|firewalld|fail2ban|wazuh|osquery|crowdsec)',s)

@rule('RL26',HIGH,'T1204','Security software found something',
      'Microsoft Defender recorded a detection.',
      'Read the path and result, and check whether it ran before it was found.',{'Malware found'})
def _(v): return True

@rule('RL27',MEDIUM,'T1055','Code started inside another program',
      'One program created a running thread in another. Debuggers and security tools do this too.',
      'Check the program that did it and what the target did afterwards.',{'Remote thread'})
def _(v): return v.path!=v.get('targetimage').lower() and not re.search(r'\\(?:csrss|wininit|winlogon|services|svchost|wmiprvse|werfault|dwm|vboxtray|vmtoolsd)\.exe$|^c:\\windows\\sysmon(?:64)?\.exe$|^c:\\programdata\\microsoft\\windows defender\\platform\\',v.path)

@rule('RL28',HIGH,'T1546.003','Program tied to a Windows management event',
      'A permanent WMI subscription starts something when a condition is met. It survives restarts.',
      'List the subscription and read what it runs.',{'WMI consumer','WMI binding'})
def _(v): return 'scm event log' not in ' '.join(v.f.values()).lower()

@rule('RL31',HIGH,'T1021','Command run from another machine',
      'The way this process started matches remote administration tools.',
      'Find the login that came just before and confirm the person and source machine.',START|{'Pipe created','Pipe connected'})
def _(v):
    if v.kind not in START:
        return re.search(r'psexe[cs]|paexec|remcom|csexec|\\winexesvc',v.get('pipename'),re.I)
    return (v.parent in ('wmiprvse.exe','wsmprovhost.exe','winrshost.exe','psexesvc.exe') and v.name in SHELLS-{'rundll32.exe','hh.exe'}
        or v.parent=='mmc.exe' and v.name in ('cmd.exe','powershell.exe') and re.search(r'/c |127\.0\.0\.1',v.cmd)
        or v.name=='psexesvc.exe' or re.search(r'\\\\127\.0\.0\.1\\(?:admin|c)\$\\',v.cmd+v.get('parentcommandline').lower())
        or v.name=='wmic.exe' and re.search(r'/node:.*process call create',v.cmd)
        or v.parent=='services.exe' and re.search(r'cmd(?:\.exe)?"? /[qc].*echo .*\\pipe\\|%comspec%',v.cmd))

AUTORUN=rx(r'\\currentversion\\winlogon\\(?:shell|userinit|notify|taskman)|image file execution options\\[^\\]+\\(?:debugger|globalflag)|silentprocessexit\\|appinit_dlls|appcertdlls|active setup\\installed components\\.*stubpath|\\control\\lsa\\(?:authentication packages|security packages|notification packages)|\\print\\monitors\\|\\currentversion\\windows\\(?:load|run)$|\\environment\\userinitmprlogonscript|\\command processor\\autorun|\\scrnsave\.exe|\\services\\ntds\\directoryserviceextpt|\\services\\[^\\]+\\parameters\\servicedll$|\\grouppolicy\\pendinggpos\\path|\\cryptsipdll\w+\\\{[^}]+\}\\dll$')
NORMAL=re.compile(r'^(?:explorer\.exe|(?:c:\\windows\\system32\\)?userinit\.exe,?|\(empty\)|(?:c:\\windows|%systemroot%)\\system32\\[\w.]+)$').search
@rule('RL32',MEDIUM,'T1547','Hidden start-up place changed',
      'A place that Windows reads at start or login was changed.',
      'Read the value and check the program it points to.',REG|FILE)
def _(v):
    if v.kind in FILE:
        return v.win and re.search(r'\\start menu\\programs\\startup\\[^\\]+$|\\wbem\\mof\\',v.get('targetfilename'),re.I) and not v.get('targetfilename').lower().endswith('desktop.ini')
    # A debugger entry names another program on purpose, so a Windows program there is not normal.
    normal=NORMAL(v.get('details').lower()) and not re.search(r'\\image file execution options\\.*\\debugger$',v.get('targetobject').lower())
    return AUTORUN(v.get('targetobject')) and not v.get('targetobject').lower().startswith('hklm\\schema\\') and not normal and not (
        'cryptsipdll' in v.get('targetobject').lower() and not re.match(r'(?!c:\\program files)(?:[a-z]:|\\)\\',v.get('details').lower())) and not (
        'active setup' in v.get('targetobject').lower() and re.search(r'^"?c:\\program files',v.get('details').lower()))

HIJACK=rx(r'\\(?:ms-settings|mscfile|exefile|folder|launcher\.systemsettings|appx\w*)\\shell\\(?:open|runas)\\command|\\app paths\\control\.exe|\\environment\\(?:windir|systemroot|cor_profiler)|\\volatile environment\\(?:windir|systemroot)')
ELEVATE=set('fodhelper.exe computerdefaults.exe eventvwr.exe sdclt.exe slui.exe wsreset.exe cmstp.exe changepk.exe sysprep.exe dccw.exe'.split())
@rule('RL33',HIGH,'T1548.002','Windows approval prompt likely avoided',
      'A trusted Windows tool was used to start something with administrator rights without asking.',
      'Check what was started and undo the registry change that made it possible.',REG|START)
def _(v):
    if v.kind in REG:
        name=v.get('targetobject').lower()
        # Windows registers store apps with a class number, not a command.
        if v.path=='c:\\windows\\system32\\svchost.exe' and '\\appx' in name and re.fullmatch(r'\{[\dA-Fa-f-]{36}\}',v.get('details')):
            return False
        return HIJACK(name) or name.endswith(('\\enablelua','\\consentpromptbehavioradmin')) and v.get('details').endswith('0)')
    return (v.path.startswith('c:\\windows \\') or v.name=='wusa.exe' and re.search(r'/extract|(?:users|temp|programdata)\\\S*\.cab',v.cmd)
        or v.parent in ELEVATE|{'perfmon.exe','wusa.exe'} and (v.name in SHELLS or '\\temp\\' in v.path)
        or v.parent=='dllhost.exe' and re.search(r'\{(?:3e5fc7f9-9a51-4367-9063-a120244fbec7|d2e7041b-2927-42fb-8e9f-7ce93b6dc937)\}',v.get('parentcommandline').lower()))

KNOWN=set('psexec.c psexec.exe powershell.exe cmd.exe certutil.exe rundll32.exe regsvr32.exe mshta.exe wscript.exe cscript.exe '
          'procdump mimikatz.exe nircmd.exe rar.exe plink adfind.exe bitsadmin.exe wmic.exe'.split())
@rule('RL35',HIGH,'T1036.003','Known tool running under another name',
      'The name stored inside the program differs from its file name.',
      'Find out who renamed it and what it was used for.',START)
def _(v):
    inner=v.get('originalfilename').lower().removesuffix('.mui')
    return inner in KNOWN and v.name and inner.split('.')[0] not in v.name

@rule('RL36',MEDIUM,'T1558','Old-style Kerberos ticket requested',
      'A weak ticket type was issued. Old systems still use it, and it can be guessed offline.',
      'Check how many services were asked for in a short time and by whom.',{'Kerberos service ticket','Kerberos ticket'})
def _(v):
    if v.f.get('status','0x0') not in ('0x0','0',''):
        return False
    if v.kind=='Kerberos ticket':
        return v.get('preauthtype')=='0' and not v.get('targetusername').endswith('$')
    name=v.get('servicename').lower()
    return v.get('ticketencryptiontype').lower() in ('0x17','0x18') and not name.endswith('$') and name!='krbtgt'

@rule('RL37',HIGH,'T1003.006','Password data requested from a domain controller',
      'Only domain controllers normally copy this data.',
      'Confirm the account. If it is not a domain controller, treat all domain passwords as exposed.',{'Directory access'})
def _(v): return re.search(r'1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c',v.get('properties').lower()) and not v.get('subjectusername').endswith('$')

def remote(v): return v.get('sourceip') not in ('::1','127.0.0.1','-','') and not v.get('user').endswith('$')
@rule('RL38',LOW,'T1021.002','Administrator share opened over the network',
      'C$ or ADMIN$ was used. Management tools do this as well.',
      'Check the source address and account.',{'Share access'})
def _(v): return re.search(r'\\(?:admin|[c-z])\$$',v.get('sharename'),re.I) and remote(v)

@rule('RL39',MEDIUM,'T1569.002','Service control over the network',
      'A remote machine opened the pipe used to manage services, tasks or the registry.',
      'Check for a new service or task at the same time.',{'Share access'})
def _(v): return v.get('relativetargetname').lower() in ('svcctl','atsvc','winreg','psexesvc','efsrpc') and remote(v)

@rule('RL40',HIGH,'T1036.007','Program disguised as a document',
      'The name shows a document ending before the real program ending.',
      'Ask the user where it came from and keep the file for checking.',START)
def _(v): return re.search(r'\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|csv|zip|rtf|html?) *\.(?:exe|scr|com|pif|bat|cmd)$',v.path)

@rule('RL41',MEDIUM,'T1068','Driver without a valid signature loaded',
      'Drivers run with full control. Some old hardware ships unsigned drivers.',
      'Look up the file hash and what installed it.',{'Driver loaded'})
def _(v): return v.get('signed').lower()=='false' or v.f.get('signaturestatus','valid').lower() not in ('valid','')

TOOLKIT=re.compile(r'invoke-(?:mimikatz|shellcode|reflectivepe|bloodhound|kerberoast|psinject|dllinjection|tokenmanipulation|powershelltcp|obfuscation|wmiexec|smbexec|ninjacopy|dcsync|allchecks|portscan|userhunter|sharefinder)|powersploit|powerview|get-gpppassword|get-keystrokes|out-minidump|amsiutils|'
                   r'virtualalloc.{0,2000}createthread|kerberosrequestorsecuritytoken|add-remoteregbackdoor|io\.compression\.(?:gzip|deflate)stream.{0,300}frombase64string|frombase64string.{0,400}(?:iex|invoke-expression)|net\.sockets\.tcpclient.{0,1500}getstream',re.I|re.S).search
@rule('RL44',HIGH,'T1059.001','PowerShell text matches known attack toolkits',
      'Words that belong to well-known attack scripts appear in what PowerShell ran.',
      'Read the full script text around this time.',SCRIPT|START)
def _(v):
    if v.kind in SCRIPT:
        return TOOLKIT(v.get('scriptblocktext') or v.get('payload'))
    return 'powershell' in v.name and TOOLKIT(v.cmd)

COMMAND={'cmd.exe','powershell.exe','pwsh.exe'}
QUIET=set('lsass.exe winlogon.exe spoolsv.exe csrss.exe smss.exe dism.exe iexplore.exe searchindexer.exe consent.exe notepad.exe '
          'calc.exe osk.exe utilman.exe sethc.exe magnify.exe narrator.exe dns.exe fxssvc.exe wermgr.exe werfault.exe mstsc.exe '
          'msdt.exe flashplayerplugin.exe mshta.exe hh.exe'.split())
@rule('RL45',HIGH,'T1059.003','Command window started by a program that should not need one',
      'System services, viewers and accessibility tools rarely start a command window.',
      'Check what the parent program was doing and whether it was changed or attacked.',START)
def _(v): return v.name in COMMAND and (v.parent in QUIET or v.parent=='svchost.exe' and re.search(r'^\S*cmd(?:\.exe)?"? *$',v.cmd))

LOCAL=re.compile(r'^(?:127\.|::1$|0:0:0:0:0:0:0:1$)').search
@rule('RL46',HIGH,'T1572','Remote desktop reached through a tunnel',
      'The remote desktop session appears to come from the machine itself. That happens when it is passed through another connection.',
      'Look for a program holding an outside connection at the same time.',START|{'Login accepted','Connection','Remote desktop login'})
def _(v):
    if v.kind=='Login accepted':
        return v.get('logontype')=='10' and LOCAL(v.get('sourceip'))
    if v.kind=='Remote desktop login':
        return LOCAL(v.get('param3') or v.get('address'))
    if v.kind=='Connection':
        return v.win and v.get('destinationport')=='3389' and LOCAL(v.get('destinationip'))
    return v.win and v.name in ('plink.exe','ssh.exe','putty.exe') and re.search(r' -[rl] \S*:\d+:\S+:\d+',v.cmd)

@rule('RL47',MEDIUM,'T1550.002','Login made with borrowed credentials',
      'The login type matches running a program with another identity, or a network login from the machine to itself.',
      'Check which program asked for it and which account was used. "Run as" does this too.',{'Login accepted'})
def _(v): return v.win and (v.get('logontype')=='9' and v.get('logonprocessname').strip().lower()=='seclogo'
                            or v.get('logontype')=='3' and LOCAL(v.get('sourceip')) and v.get('user').lower() not in ('','-','anonymous logon') and not v.get('user').endswith('$'))

@rule('RL48',MEDIUM,'T1574','Program file placed in the Windows folder by a user program',
      'Only Windows and installers should write programs there.',
      'Check the file signature and what wrote it.',FILE)
def _(v):
    name=v.get('targetfilename').lower()
    return v.win and (name.startswith('c:\\windows \\') or re.search(r'^c:\\windows\\(?:system32|syswow64)\\(?:[^\\]+\\)?[^\\]+\.(?:dll|exe|sys|cpl|scr)$',name)
                      and '\\' in v.path and not re.search(r'^c:\\(?:windows|program files|\$windows)|\\driverstore\\',v.path))

@rule('RL49',MEDIUM,'T1574.001','Windows program loaded a library from a user folder',
      'A trusted program was made to run code that sits where any user can write.',
      'Keep a copy of the library and check when it appeared.',{'Library loaded'})
def _(v): return re.search(r'^c:\\windows\\(?!temp\\)',v.path) and v.name!='explorer.exe' and v.get('signed').lower()!='true' and re.search(r'\\(?:users|temp|programdata|perflogs)\\[^\0]*\.(?:dll|cpl|ocx|tmp)$',v.get('imageloaded').lower()) and '\\assembly\\' not in v.get('imageloaded').lower()

@rule('RL61',MEDIUM,'T1112','Remote desktop settings changed',
      'Remote access was opened or its limits were changed.',
      'Confirm that remote desktop is wanted here. Turn it off if not.',REG)
def _(v):
    name,data=v.get('targetobject').lower(),v.get('details').lower()
    return (name.endswith('\\fdenytsconnections') and data.endswith('0)') or name.endswith('\\fsinglesessionperuser') and data.endswith('0)')
        or name.endswith('\\rdp-tcp\\portnumber') and 'd3d' not in data or name.endswith('\\termservice\\parameters\\servicedll') and 'termsrv.dll' not in data)

@rule('RL62',MEDIUM,'T1055','Program opened a system process with full rights',
      'Full access allows reading and changing everything the system process does.',
      'Check the program. Security tools and debuggers are the usual harmless cause.',{'Process opened'})
def _(v):
    return (base(v.get('targetimage')) in ('winlogon.exe','services.exe','wininit.exe','csrss.exe','smss.exe') and v.get('grantedaccess').lower() in ('0x1fffff','0x1f3fff','0x1f1fff','0x1f0fff')
        and (v.name in COMMAND|{'python.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe'} or re.search(r'\\(?:users|temp|programdata)\\',v.path)))

@rule('RL63',MEDIUM,'T1204.002','Script file opened from a user or download folder',
      'Script files sent by mail or downloaded are a common way in. Some offices use them for daily work.',
      'Ask where the file came from and read it with a text editor.',START)
def _(v): return v.name in ('wscript.exe','cscript.exe','mshta.exe') and re.search(r'\\(?:users|temp|programdata)\\[^"]*\.(?:hta|jse?|vb[se]|wsf|wsh|sct)\b',v.cmd)

@rule('RL64',MEDIUM,'T1197','Background transfer from an unusual address',
      'The Windows transfer service fetched something from an address that is not a large software supplier.',
      'Check the address and the file it saved.',{'Background transfer'})
def _(v): return v.get('url') and not re.search(r'^https?://[^/]*\.?(?:microsoft|windowsupdate|live|msedge|office|office365|azureedge|akamaized|google|googleapis|gvt1|mozilla|adobe|dell|hp|lenovo|intel|nvidia|[a-z0-9]+\.windows)\.(?:com|net)(?::\d+)?/|^https?://oneclient\.sfx\.ms/',v.get('url').lower())

@rule('RL65',HIGH,'T1505.001','Database command feature switched on',
      'This setting lets the database run system commands.',
      'Switch it off if nobody asked for it, then check which commands the database ran.',{'Database setting'})
def _(v): return re.search(r"xp_cmdshell'? \S*.*\b0\b.*\b1\b|xp_cmdshell",v.get('message')) and not re.search(r'\b1\b\W+0\W*$',v.get('message'))

# Linux and macOS

PROGRAM=START|{'Sudo command'}
@rule('RL50',HIGH,'T1105','Downloaded script sent straight to a shell',
      'Content from the network was executed without being saved or checked. Many install guides also do this.',
      'Look up the address and find out who or what ran the command.',PROGRAM)
def _(v): return not v.win and re.search(r'\b(?:curl|wget)\b[^|;&]{0,300}(?:https?://|\d+\.\d+\.\d+\.\d+)[^|;&]{0,300}\|\s*(?:sudo (?:-\w+ )*)?(?:ba|z|da|k)?sh\b|(?:ba)?sh -c "?\$\((?:curl|wget)|(?:ba)?sh <\((?:curl|wget)',v.cmd)

@rule('RL51',HIGH,'T1059.004','Interactive shell opened through a script or network tool',
      'This form is used to turn a remote connection into a full terminal. Terminal software can look similar.',
      'Find the network connection of the parent program and what was typed afterwards.',START)
def _(v): return not v.win and re.search(r'pty\.spawn|/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b.* -\w*[ec]\b ?\S*sh|socat .*exec:|socket\.socket.*(?:dup2|subprocess|pty)|mkfifo .*\|.*(?:nc|telnet)|perl -\w*e .*socket|php -r .*fsockopen',v.cmd)

@rule('RL52',HIGH,'T1218','Program started through the system loader',
      'Running a file through the loader works even when the file is not marked as a program.',
      'Keep a copy of the file and check what it changed.',START)
def _(v): return not v.win and re.search(r'^\S*ld(?:-linux)?[\w.-]*\.so[\w.]* (?:--\S+ )*(?!/(?:usr|lib|lib64|bin|sbin|snap)/|/\S+ --version)/\S+',v.cmd)

READERS=set('cat less more head tail tac grep awk gawk sed cp mv tar scp rsync base64 xxd strings curl vim vi nano dd od cut zip gzip'.split())
def reader(v): return not v.win and (v.name in READERS or base(v.cmd.split(' ')[0]) in READERS)

@rule('RL53',HIGH,'T1003.008','Password file read with a general tool',
      'The file with password hashes was opened directly. Backup jobs may do this.',
      'Check who ran it. If unexpected, change the passwords of all local accounts.',PROGRAM)
def _(v): return reader(v) and re.search(r'/etc/(?:shadow|gshadow|master\.passwd)\b',v.cmd) or v.name=='unshadow'

@rule('RL54',MEDIUM,'T1552.004','Private key read with a general tool',
      'A file that usually holds a private key was opened directly.',
      'Confirm the reason. Replace the key if you cannot.',PROGRAM)
def _(v): return reader(v) and '.pub' not in v.cmd and re.search(r'(?:^| )\S*(?:/\.ssh/id_\w+|_key\.pem|private\S*\.(?:pem|key)|/ssl/private/\S+|\.p12|\.pfx)(?: |$)',v.cmd)

@rule('RL55',MEDIUM,'T1040','Network traffic capture started',
      'The tool can read passwords sent without encryption. Network staff use it too.',
      'Ask the person. Check which logins without encryption were active.',START)
def _(v): return v.name in ('tcpdump','tshark','dumpcap','ettercap','bettercap','dsniff','windump.exe') or v.name=='pktmon.exe' and 'start' in v.cmd

@rule('RL56',HIGH,'T1485','Backups or a whole folder deleted',
      'Everything in a data, backup or system folder was removed by one command.',
      'Stop writes to the disk and check the backups kept elsewhere.',PROGRAM)
def _(v): return not v.win and (re.search(r'^(?:\S*/)?rm (?=.*-\w*[rf])',v.cmd) and re.search(r' (?:/var/(?:backups|lib|www)|/(?:media|mnt|srv)(?:/[^/ ]+)?|/(?:home|backup|data|opt|root|etc|boot))(?:/[^/ ]+)?/?\*?(?: |$)| /(?:\*| |$)',v.cmd)
                               or re.search(r'^(?:\S*/)?mkfs\.|\bdd .*of=/dev/(?:sd|nvme|vd)|\bwipefs\b.* -a',v.cmd))

@rule('RL57',MEDIUM,'T1531','Account deleted',
      'An account was removed. That can also lock its owner out.',
      'Confirm the request and keep a copy of the home folder.',{'Account deleted'}|START)
def _(v):
    if v.kind=='Account deleted':
        return not v.get('targetusername').endswith('$')
    return v.name in ('userdel','deluser') or v.name in NET and re.search(r'\buser\b.*/del',v.cmd)

@rule('RL58',MEDIUM,'T1059','Program ran from a temporary or hidden folder',
      'Files here are easy to drop and easy to miss. Build and update tools use such folders as well.',
      'Keep a copy of the file and check where it came from.',START)
def _(v): return not v.win and (re.search(r'^/(?:tmp|var/tmp|dev/shm)/|/\.[^/]+/[^/]+$|^/memfd:',v.path) and not re.search(r'/\.(?:vscode|cargo|rustup|local|nvm|pyenv|npm|cache/(?:pip|go-build))',v.path)
                               or re.search(r'^(?:\S*/)?(?:ba|da|z)?sh /(?:tmp|var/tmp|dev/shm)/',v.cmd))

@rule('RL59',LOW,'T1489','Service stopped by hand',
      'Someone stopped or disabled a service.',
      'Check whether maintenance was planned.',START)
def _(v): return not v.win and re.search(r'^(?:\S*/)?(?:systemctl (?:stop|disable|mask|kill)|service \S+ stop)\b',v.cmd)

MANAGERS=set('dpkg apt apt-get rpm dnf yum snapd systemd puppet ruby ansible cloud-init update-rc.d deb-systemd-helper systemctl netplan perl zypper pacman'.split())
@rule('RL60',MEDIUM,'T1543','Start-up or login file changed on Linux',
      'A file that runs programs or grants access by itself was written outside a software install.',
      'Read the file and compare it with a backup.',FILE)
def _(v): return not v.win and v.name not in MANAGERS and re.search(r'^/etc/(?:cron[^/]*(?:/|$)|systemd/system/|ld\.so\.preload$|rc\.local$|profile(?:\.d/|$)|sudoers|passwd$|shadow$|pam\.d/|init\.d/)|/\.ssh/authorized_keys\d?$|/var/spool/cron/|/\.(?:bashrc|profile|bash_profile|zshrc)$',v.get('targetfilename'))

# Checks that need more than one record

DISCOVERY=dict.fromkeys('whoami id hostname ipconfig ifconfig systeminfo tasklist quser qwinsta nltest arp netstat route uname w who last lastlog '
                        'ss groups ps dsquery lscpu cmdkey gpresult getent'.split(),'')
DISCOVERY.update(net=r'\b(?:user|group|localgroup|view|share|session|accounts|config|use$)',net1=r'\b(?:user|group|localgroup|view|share|session|accounts|config)',
                 wmic=r'\bget\b',reg=r'\bquery\b',cat=r'/etc/(?:passwd|issue|os-release|group|hosts)',sc=r'\bquery',ip=r'\b(?:a|addr|route|r)\b',
                 netsh=r'\bshow\b',find=r'-perm',sudo=r'-l$')
def discovery(starts):
    """Several different 'where am I' commands under one parent within five minutes."""
    groups=defaultdict(list)
    for v in starts:
        n=v.name.removesuffix('.exe')
        if n in DISCOVERY and re.search(DISCOVERY[n],v.cmd):
            f=v.f
            groups[v.e['host'],v.e['parent'] or f.get('creatorpid',''),f.get('user','')].append(
                (datetime.fromisoformat(v.e['time']),'net' if n=='net1' else n,v.e['event']))
    for rows in groups.values():
        rows.sort(key=lambda r:(r[0],r[2]))
        first=0
        best=None
        for i,row in enumerate(rows):
            while (row[0]-rows[first][0]).total_seconds()>300:
                first+=1
            names={r[1] for r in rows[first:i+1]}
            if len(names)>=4 and (not best or len(names)>len(best[0])):
                best=names,[r[2] for r in rows[first:i+1]]
        if best:
            yield dict(rule='RL34',level=MEDIUM,technique='T1082',title='Several look-around commands in a row',
                       reason=f'{len(best[0])} different commands ({", ".join(sorted(best[0]))}) ran within five minutes from one parent. Support staff and scripts do this too.',
                       check='Check who was logged in and what came next.',evidence=best[1])

def logins(events):
    """Many failed logins: one source against many accounts, or many tries."""
    fails=defaultdict(list)
    for e in events.values():
        f=e['fields']
        if e['kind'] in ('Login failed','Kerberos failure') or e['kind']=='Credential check' and f.get('status','0x0').lower() not in ('0x0','0'):
            who=(f.get('targetusername') or f.get('user') or '').lower()
            source=f.get('sourceip') or f.get('workstation') or ''
            if source not in ('','-','127.0.0.1','::1') and not who.endswith('$'):
                fails[e['host'],source].append((datetime.fromisoformat(e['time']),e['event'],who,int(f.get('repeats',1))))
    for (host,source),rows in fails.items():
        rows.sort()
        first=0
        spray=burst=None
        for i,row in enumerate(rows):
            while (row[0]-rows[first][0]).total_seconds()>600:
                first+=1
            window=rows[max(first,i-399):i+1]
            names={r[2] for r in window if r[2]}
            tries=sum(r[3] for r in window)
            if len(names)>=6 and (not spray or len(names)>spray[0]):
                spray=len(names),tries,[r[1] for r in window]
            if tries>=10 and (not burst or tries>burst[0]):
                burst=tries,[r[1] for r in window]
        if spray:
            yield dict(rule='RL29',level=HIGH,technique='T1110.003',title='One source tried many accounts',
                       reason=f'{source} failed against {spray[0]} different accounts ({spray[1]} tries) within ten minutes.',
                       check='Block or check the source. Look for a successful login from it afterwards.',evidence=spray[2])
        elif burst:
            yield dict(rule='RL30',level=MEDIUM,technique='T1110.001',title='Many failed logins from one source',
                       reason=f'{source} failed {burst[0]} times within ten minutes. A saved old password can cause this.',
                       check='Check the source and whether any login succeeded.',evidence=burst[1])

def scan(events,extra=()):
    """Run single-record rules, then sequences. Repeats of the same thing on one host become one lead."""
    table=defaultdict(list)
    for r in RULES:
        for k in r['kinds']:
            table[k].append(r)
    extra=list(extra)
    if extra:
        import sigma
        index=sigma.Index(extra)
    grouped={}
    starts=[]
    for e in events.values():
        rules=table.get(e['kind'],())
        if extra:
            rules=[*rules,*index.find(e)]
        if not rules:
            continue
        v=View(e)
        if e['kind'] in START:
            starts.append(v)
        for r in rules:
            if r['test'](v):
                about=v.get('sourceip') if e['channel']=='web' else v.path or v.get('servicename') or v.get('taskname') or v.get('targetusername') or v.get('user')
                detail=v.cmd or next((v.f[k] for k in ('targetobject','targetfilename','targetimage','sharename') if v.f.get(k)),'')
                key=r['id'],e['host'],about.lower(),detail.lower()
                if key in grouped:
                    grouped[key]['evidence'].append(e['event'])
                else:
                    grouped[key]=dict(rule=r['id'],level=r['level'],technique=r['technique'],title=r['title'],reason=r['why'],check=r['check'],evidence=[e['event']])
    # PowerShell records its own start as well. That is the same thing seen twice.
    plain=lambda key:(key[0],key[1],key[3].replace('"',''))
    full={plain(k) for k in grouped if k[2]!='powershell.exe'}
    for key in [k for k in grouped if k[2]=='powershell.exe' and k[3] and plain(k) in full]:
        del grouped[key]
    import rules_more
    return [*grouped.values(),*discovery(starts),*logins(events),*rules_more.sequences(events)]
