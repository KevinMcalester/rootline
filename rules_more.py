# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""More built-in checks, and checks that need several records to see anything."""
import re
from collections import defaultdict
from datetime import datetime
from urllib.parse import unquote_plus
from rules import (HIGH,MEDIUM,LOW,START,FILE,REG,SCRIPT,SERVICE,ENGINE,ODD,PROGRAM,WEB,COMMAND,NET,MANAGERS,base,rule,rx,reader)

SEQUENCES=[]
def sequence(ident,level,technique,title,why,check):
    """The function yields (text for this case, record numbers)."""
    def add(fn):
        SEQUENCES.append(dict(id=ident,level=level,technique=technique,title=title,why=why,check=check,fn=fn))
        return fn
    return add

USERDIR=r'\\(?:users|temp|tmp|programdata|perflogs|\$recycle\.bin)\\'
def seconds(e):
    return datetime.fromisoformat(e['time']).timestamp()

# Windows programs

@rule('RL66',MEDIUM,'T1027','Command text made hard to read',
      'Words are split up, put together from pieces or written as numbers. Some packaged scripts look like this too.',
      'Put the pieces together and read what it really runs.',START|ENGINE)
def _(v):
    raw=v.get('commandline')[:8000]
    s=raw.lower()
    return v.win and v.name in COMMAND|{'wscript.exe','mshta.exe'} and (
        len(re.findall(r'\w\^\w',raw))>=5 or len(re.findall(r'\w`\w',raw))>=5 or len(re.findall(r"""['"]\s?\+\s?['"]""",raw))>=4
        or re.search(r'\$(?:pshome|shellid|env:comspec|env:public)\s*\[\s*\d+\s*[\],]|\$verbosepreference\.tostring\(\)\s*\[',s)
        or s.count('[char]')>=4 or len(re.findall(r'%\w+:~-?\d+',s))>=3 or len(re.findall(r'\{\d+\}',s))>=4 and ' -f' in s)

HIDE=rx(r'\s[-/]w(?:i(?:n\w*)?)?\s+(?:h|1\b)')
BYPASS=rx(r'\s[-/]e(?:p|x\w*)\s+(?:b|u)')
@rule('RL67',MEDIUM,'T1564.003','PowerShell with a hidden window and limits ignored',
      'Both options together mean nobody should see it and the script policy does not count. Management tools do this too.',
      'Read the script it ran and what started it.',START|ENGINE)
def _(v): return 'powershell' in v.name+v.cmd[:80] and HIDE(v.cmd) and BYPASS(v.cmd) and not re.search(r'^c:\\program files',v.get('parentimage').lower())

@rule('RL68',MEDIUM,'T1482','Company directory searched from the command line',
      'The command lists domain controllers, trusts, administrators or service accounts.',
      'Check whether this person manages the domain.',START|SCRIPT)
def _(v):
    s=v.script()
    return (v.kind in START and v.name in NET and re.search(r'\bgroup\b.*(?:domain|enterprise) (?:admins|controllers).*/dom',v.cmd) and '/add' not in v.cmd
        or re.search(r'nltest\S* .*/(?:domain_trusts|dclist|all_trusts)|\badfind\S* .*-|dsquery\S* (?:\*|user|computer|group|server|trust)|setspn\S* .*-q +\*/|'
                     r'get-ad(?:trust|domaincontroller)\b|getcurrentdomain\(\)|get-domain(?:trust|controller|user)\b|serviceprincipalname=\*',s) and not ('function ' in s and v.kind in SCRIPT))

RMM=rx(r'^(?:anydesk|teamviewer\w*|screenconnect[\w.]*|rustdesk\w*|ateraagent|splashtop\w*|meshagent\w*|ultraviewer\w*|supremo\w*|logmein\w*|client32|dwagent|dwagsvc|tacticalrmm|aa_v3|gotohttp\w*|rutserv|remoteutilities\w*|ngrok|tmate)(?:\.exe)?$')
@rule('RL69',LOW,'T1219','Remote control software ran',
      'It gives someone elsewhere control of this machine. Many support teams use it.',
      'Confirm that it is supposed to be installed and who can connect.',START|SERVICE)
def _(v):
    if v.kind in SERVICE:
        return RMM(base(v.get('imagepath').strip('"').split('"')[0].split(' /')[0]))
    return RMM(v.name)

@rule('RL71',MEDIUM,'T1560.001','Archive made with a password',
      'Files were packed so that others cannot look inside. People also do this to send private documents.',
      'Find the archive, its size and where it went.',PROGRAM)
def _(v): return (v.name in ('rar.exe','winrar.exe','rar') and re.search(r'\sa(?=\s).*\s-(?:hp|p)\S',v.cmd) or re.search(r'^7z\w*(?:\.exe)?$',v.name) and re.search(r'\sa(?=\s).*\s-p\S',v.cmd)
                  or v.name=='zip' and re.search(r'\s(?:-\w*[pP]\w* \S|--password|-\w*e\w* )',v.get('commandline')) and not v.win)

@rule('RL72',MEDIUM,'T1567','Files sent out with a transfer tool',
      'The command copies data to another place on the internet. Backups are often made the same way.',
      'Check the destination, the amount and who set it up.',PROGRAM)
def _(v): return (re.search(r'\brclone(?:\.exe)?"? .*\b(?:copy|sync|move|copyto)\b',v.cmd) or v.name in ('megasync.exe','megacmdserver.exe','mega-put.exe','mega-put')
                  or v.name.removesuffix('.exe')=='curl' and re.search(r'\s(?:-T|--upload-file|-F|--form|--data-binary @|-d @)\s?\S',v.f.get('commandline','')) and re.search(r'(?:https?|ftp)://(?!localhost|127\.)',v.cmd)
                  or v.name in ('winscp.exe','winscp.com') and re.search(r'/command.*put ',v.cmd))

@rule('RL73',MEDIUM,'T1572','Tunnel or port forward opened',
      'Traffic is passed through this machine or brought in from outside past the firewall. Developers do it too.',
      'Find out what it reaches and close it if nobody needs it.',PROGRAM)
def _(v): return (re.search(r'\bportproxy\b.*\badd\b',v.cmd) or re.search(r'^(?:ngrok|chisel|frpc|frps|gost|bore|ligolo\S*|revsocks|iox|rathole)(?:\.exe)?$',v.name)
                  or v.name.startswith('cloudflared') and re.search(r'\btunnel\b',v.cmd) or v.name.removesuffix('.exe') in ('ssh','plink') and re.search(r'\s-\w*[RD]\s?\S*\d',v.get('commandline'))
                  or v.name=='socat' and re.search(r'tcp\d?-listen:\S* \S*tcp',v.cmd))

@rule('RL74',HIGH,'T1070','Traces removed from the disk',
      'The file system journal was deleted or free space was overwritten, which makes recovery harder.',
      'Ask who did it. Copies of the logs elsewhere are now more important.',START)
def _(v): return re.search(r'fsutil\S* +usn +deletejournal',v.cmd) or v.name=='cipher.exe' and re.search(r'/w:',v.cmd) or re.search(r'^sdelete(?:64)?\.exe$',v.name) or v.get('originalfilename').lower()=='sdelete.exe'

@rule('RL77',HIGH,'T1112','Password protection weakened in the registry',
      'The change makes Windows keep readable passwords or removes the guard around them.',
      'Undo the value, restart, and check who logged in after the change.',REG|START)
def _(v):
    if v.kind in REG:
        name,data=v.get('targetobject').lower(),v.get('details').lower()
        zero,one=data in ('0',) or data.endswith('(0x00000000)'),data=='1' or data.endswith('(0x00000001)')
        return one and name.endswith('\\wdigest\\uselogoncredential') or zero and name.endswith(('\\lsa\\runasppl','\\lsa\\disablerestrictedadmin','\\lsa\\limitblankpassworduse'))
    return re.search(r'uselogoncredential.* /d "?1|(?:runasppl|disablerestrictedadmin).* /d "?0',v.cmd)

ACCESS=r'(?:sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\.exe'
@rule('RL78',HIGH,'T1546.008','Login screen helper replaced',
      'These tools can be opened before anyone logs in. Replacing one gives a command window there.',
      'Compare the file with a clean copy and check who changed it.',FILE|START|REG)
def _(v):
    if v.kind in REG:
        return re.search(r'\\image file execution options\\'+ACCESS+r'\\debugger$',v.get('targetobject').lower())
    if v.kind in FILE:
        return re.search(r'^c:\\windows\\system32\\'+ACCESS+'$',v.get('targetfilename').lower()) and not re.search(r'\\(?:tiworker|trustedinstaller|poqexec|svchost|dism\w*|wuauclt)\.exe$',v.path)
    return re.fullmatch(ACCESS,v.name) and v.get('originalfilename').lower() in ('cmd.exe','powershell.exe','explorer.exe') or re.search(r'\b(?:copy|move|ren|takeown|icacls)\b.*\\system32\\'+ACCESS,v.cmd)

@rule('RL79',MEDIUM,'T1546.015','Program component redirected for one user',
      'A component that other programs load was pointed to a file in a user folder.',
      'Check the file. The programs that use this component run it without asking.',REG)
def _(v): return re.search(r'^(?:hku|hkcu|hkey_users|\\registry\\user).*\\clsid\\\{[^}]+\}\\(?:inprocserver32|localserver32|treatas|scriptleturl)(?:\\\(default\))?$',v.get('targetobject').lower()) and re.search(USERDIR+r'|^%(?:appdata|temp|localappdata|public)%|scrobj',v.get('details').lower()) and not re.search(r'\\appdata\\local\\(?:microsoft|google|programs)\\',v.get('details').lower())

@rule('RL80',HIGH,'T1564.004','Program hidden behind another file',
      'Windows files can carry hidden attachments that Explorer does not show. This one was used to store or start a program.',
      'List the attachments with dir /r and keep a copy.',START|{'File stream'})
def _(v):
    name=v.get('targetfilename').lower() if v.kind=='File stream' else v.cmd
    if v.kind=='File stream':
        return re.search(r':[^\\:]+\.(?:exe|dll|ps1|vbs|js|bat|hta)$',name[3:])
    return v.win and re.search(r'[a-z]:\\[^"|<>:]{1,300}\.\w{1,5}:[\w.-]+\.(?:exe|dll|ps1|vbs|js|bat|hta)\b',name)

@rule('RL81',MEDIUM,'T1553.004','Trusted root certificate added',
      'The machine now trusts everything signed by this certificate. Company management adds them as well.',
      'Check the name on the certificate and who asked for it.',START|REG|SCRIPT)
def _(v):
    if v.kind in REG:
        return re.search(r'\\systemcertificates\\root\\certificates\\[0-9a-f]{40}\\blob$',v.get('targetobject').lower()) and not re.search(r'\\(?:svchost|lsass|tiworker|poqexec)\.exe$',v.path)
    return re.search(r'certutil\S* .*-addstore .*\broot\b|import-certificate.*cert:\\localmachine\\root',v.script())

@rule('RL88',MEDIUM,'T1562.004','Firewall opened for a program or port',
      'A rule was added that lets traffic in. Installers do this for programs in the usual folders.',
      'Check which program or port it is for. Remove the rule if nobody needs it.',START|SCRIPT|{'Firewall rule added'})
def _(v):
    if v.kind=='Firewall rule added':
        # 1 means incoming.
        app=v.get('applicationpath').lower()
        return v.f.get('direction','1')=='1' and (re.search(USERDIR,app) and not re.search(r'\\appdata\\local\\(?:microsoft|programs|google)|\\programdata\\microsoft\\windows defender\\',app)
            or v.name in ('netsh.exe','powershell.exe','wmiprvse.exe') and not re.search(r'^(?:c:|%programfiles%)\\(?:program files|windows\\system32\\svchost)',app))
    return re.search(r'advfirewall firewall add rule.*(?:action=allow|action="?allow)|firewall add (?:portopening|allowedprogram)|new-netfirewallrule.*allow',v.script()) and not re.search(r'^c:\\(?:program files|windows\\installer)',v.get('parentimage').lower())

@rule('RL91',MEDIUM,'T1562.010','Old PowerShell version started',
      'Version 2 does not record what scripts do.',
      'Look for the reason. Very old software is the only usual one.',START|{'Script engine started'})
def _(v):
    if v.kind=='Script engine started':
        # On Windows 7 version 2 is simply the one that is there, so only a request for it counts.
        return v.get('engineversion').startswith('2.') and re.search(r'\s[-/]v(?:er\w*)?\s+2(?:\.0)?\b',v.cmd)
    return 'powershell' in v.name and re.search(r'\s[-/]v(?:er\w*)?\s+2(?:\.0)?\b',v.cmd)

@rule('RL92',MEDIUM,'T1021.002','Whole drive shared on the network',
      'The new share opens a complete drive or the Windows folder to others.',
      'Check who made it and who can read it.',START|{'Share created'})
def _(v):
    if v.kind=='Share created':
        return re.fullmatch(r'(?:\\\\\?\\)?[a-z]:\\(?:windows\\?)?',v.get('sharelocalpath').lower()) and not re.search(r'(?:admin|[a-z])\$$',v.get('sharename').lower())
    return v.name in NET and re.search(r'\bshare\b.*=[a-z]:\\?(?:"| |$|windows)',v.cmd)

@rule('RL93',HIGH,'T1555.003','Saved browser passwords or cookies copied',
      'A program that is not the browser touched the files where browsers keep logins.',
      'Change the saved passwords and end open sessions, starting with mail and banking.',PROGRAM|SCRIPT)
def _(v):
    s=v.script()
    return v.name not in ('chrome.exe','msedge.exe','firefox.exe','brave.exe','opera.exe') and re.search(
        r'\b(?:copy|xcopy|robocopy|esentutl|cp|sqlite3|cat|tar|type|copy-item|scp|zip|7z)\b.{0,300}(?:\\user data\\|/google-chrome/|/chromium/|/\.mozilla/|\\firefox\\profiles).{0,80}(?:login data|cookies|web data|logins\.json|key[34]\.db|local state)',s)

@rule('RL94',MEDIUM,'T1218.011','Library from a user folder started with a Windows tool',
      'rundll32 or regsvr32 ran code that sits where any user can write.',
      'Keep a copy of the library and find out where it came from.',START)
def _(v):
    # Only the library counts, not a document handed to a Windows library.
    m=re.search(r'(?:rundll32|regsvr32)(?:\.exe)?"?((?: [/-]\S+)*) +(?:"([^"]+)"|(.+?\.\w{2,4})(?=[" ,]|$))(.?)',v.cmd)
    if not m or v.name not in ('rundll32.exe','regsvr32.exe'):
        return False
    lib=(m[2] or m[3])
    if re.search(r'\\appdata\\local\\(?:microsoft|google|programs)\\',lib):
        return False
    return (re.search(r'\\(?:users\\public|temp|programdata|perflogs|downloads)\\[^"]*\.\w{2,4}|\\appdata\\(?:roaming|local)\\[^"]*\.(?:dll|ocx|tmp|dat|png|jpg|txt|log)\b',lib)
        or v.name=='rundll32.exe' and re.search(r'\.(?:png|jpe?g|txt|log|dat|tmp|gif|ini)$',lib.split(',')[0]))

LURE=r'(?:powershell|pwsh|mshta|cmd|curl|msiexec|wscript|rundll32|regsvr32|bitsadmin|certutil)'
@rule('RL95',HIGH,'T1204.004','Command pasted into the Run box',
      'Web pages that pretend to be a check or a repair ask people to paste such a command.',
      'Ask the user which page told them to do it. Check what was downloaded.',START|REG)
def _(v):
    if v.kind in REG:
        return re.search(r'\\explorer\\runmru\\[a-z]$',v.get('targetobject').lower()) and re.search(r'\b'+LURE+r'\b.*(?:https?:|\biwr\b|\birm\b|\biex\b|-e\w* |\\\\[\w.-]+\\|[-/]w\w* h)',v.get('details').lower())
    return v.parent=='explorer.exe' and v.name in ('powershell.exe','pwsh.exe','mshta.exe','cmd.exe','msiexec.exe') and re.search(r'https?://|\b(?:iwr|irm)\b|frombase64|downloadstring',v.cmd) and not re.search(r'\.lnk|\\program files',v.cmd)

SITE=rx(r'\\(?:inetpub|wwwroot|htdocs|frontend\\httpproxy|tomcat[^\\]*\\webapps|web server extensions)\\.*\.(?:aspx?|ashx|asmx|php\d?|jspx?|cfm)$|^/(?:var/www|srv/www|srv/http|usr/share/nginx|opt/[^/]*tomcat[^/]*/webapps)/.*\.(?:php\d?|phtml|jspx?|cgi|pl|py)$')
@rule('RL96',HIGH,'T1505.003','Web server wrote a page that can run code',
      'The web service itself created a script inside the website. Some site builders and updates do this.',
      'Read the file. Compare the time with the web access log.',FILE)
def _(v): return SITE(v.get('targetfilename')) and (v.name in WEB or v.name in COMMAND|{'sh','bash','dash','curl','wget','certutil.exe'} or re.match(r'php-?fpm|php\d|tomcat|java$',v.name))

OLD_DRIVERS=rx(r'^(?:rtcore(?:32|64)|dbutil_2_3|dbutildrv2|gdrv\d?|iqvw64e?|zam(?:64|guard64)|truesight|aswarpot|mhyprot\d?|winring0(?:x64)?|asrdrv\d+|ene\.?|kprocesshacker|procexp152|viragt64|amsdk|wsftprm|bdapiutil64|echo_driver|hw64|msio64|phymemx64|elrawdsk|rentdrv2?)\.sys$')
@rule('RL97',HIGH,'T1068','Driver known to have a serious weakness loaded',
      'Attackers bring old signed drivers to switch off security software. Some tuning and hardware tools still ship them.',
      'Check what installed it. Remove it if the tool is not needed.',{'Driver loaded'}|SERVICE|FILE)
def _(v):
    name=base(v.get('imageloaded') or v.get('imagepath').strip('"') or v.get('targetfilename'))
    # Process Explorer loads its own driver. That one counts only when something else brings it.
    return OLD_DRIVERS(name) and not (name.startswith('procexp') and (v.kind=='Driver loaded' or 'procexp' in v.name))

@rule('RL99',MEDIUM,'T1140','Hidden file decoded with a Windows tool',
      'certutil turned text back into a file. That is a way to bring programs past filters.',
      'Look at the file it wrote and whether it ran.',START)
def _(v): return (v.name=='certutil.exe' or v.get('originalfilename').lower()=='certutil.exe') and re.search(r'\s[-/]decode(?:hex)?\b',v.cmd)

@rule('RL101',MEDIUM,'T1562.001','Activity recorder stopped or its settings changed',
      'Sysmon or the log service was stopped or given other rules. Updates and shutdowns do this too.',
      'Compare the settings with the ones you deployed.',{'Sensor state changed','Service stopped'})
def _(v): return v.kind=='Sensor state changed' and v.get('state').lower()=='stopped' or v.kind=='Service stopped' and re.search(r'^(?:auditd|rsyslogd?|sysmon)\b',v.get('servicename').lower())

@rule('RL107',MEDIUM,'T1070.006','File date set back',
      'A program file was given an older date, which hides it among old files. Unpacking tools also keep old dates.',
      'Trust the record time, not the date shown by the file.',{'File time changed'}|PROGRAM)
def _(v):
    if v.kind in PROGRAM:
        return not v.win and re.search(r'^(?:\S*/)?touch (?:.* )?(?:-\w*[rt]\b|--reference|-d ).*(?:/etc/|/bin/|/usr/|/var/www|/tmp/|/lib)',v.cmd) or v.win and re.search(r'\.(?:creationtime|lastwritetime)(?:utc)? *= ',v.cmd)
    try:
        old,new=(datetime.fromisoformat(v.get(k)[:19].strip()) for k in ('previouscreationutctime','creationutctime'))
    except ValueError:
        return False
    # Installers keep the old dates of what they unpack. Script tools and changes inside Windows are the odd ones.
    own=v.name in COMMAND|{'python.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe'} or re.search(USERDIR,v.path) and re.search(r'^c:\\windows\\(?:system32|syswow64)\\',v.get('targetfilename').lower())
    return own and (old-new).days>30 and re.search(r'\.(?:exe|dll|sys|ps1|bat|vbs|aspx?|php|jsp)$',v.get('targetfilename').lower())

@rule('RL127',MEDIUM,'T1021.003','Script tool talked to the management ports of another machine',
      'Ports 135 and 5985 are used to control Windows machines from elsewhere. Administrators do this from scripts too.',
      'Look at the other machine at the same time for new programs, tasks or services.',{'Connection'})
def _(v): return v.win and v.name in COMMAND-{'cmd.exe'}|{'wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe'} and v.get('destinationport') in ('135','5985','5986') and v.f.get('initiated','true').lower()=='true' and not re.match(r'127\.|::1$|0:0:',v.get('destinationip'))

@rule('RL128',MEDIUM,'T1055.012','Windows tool started a system program it has no use for',
      'Code can hide by starting a trusted program and replacing what is inside it.',
      'Check what rundll32 or regsvr32 was running, and what the new program contacted.',START)
def _(v): return v.parent in ('rundll32.exe','regsvr32.exe','mshta.exe','wscript.exe','cscript.exe') and v.name in ('wermgr.exe','svchost.exe','explorer.exe','dllhost.exe','notepad.exe','msiexec.exe','backgroundtaskhost.exe','werfault.exe','searchprotocolhost.exe','gpupdate.exe') and not (v.name in ('werfault.exe','explorer.exe','notepad.exe','msiexec.exe') and ' ' in v.cmd.strip().strip('"'))

@rule('RL129',LOW,'T1552.001','Password written in a command',
      'Anyone who can read the process list or the logs can see it.',
      'Change that password, and use a safer way to pass it on.',START)
def _(v): return re.search(r'(?:^|[\s/-])(?:password|passwd|pwd)[=:]\S{3,}|\bnet1?(?:\.exe)?"? use .*/user:\S+ (?!/|\*)\S+|\b(?:mysql|mysqldump)\b.* -p\w{4,}|sshpass -p ?\S+',v.cmd) and not re.search(r'password[=:](?:"")?(?:\s|$|%|\$|\*)',v.cmd)

@rule('RL130',LOW,'T1564.001','Program file hidden',
      'The file no longer shows up in Explorer.',
      'List it with dir /a and check what it is.',START)
def _(v): return v.name=='attrib.exe' and re.search(r'\+[hs]\b',v.cmd) and re.search(r'\.(?:exe|dll|ps1|bat|vbs|js|scr|sys)\b',v.cmd)

# Domain and account records

@rule('RL84',HIGH,'T1098','Directory entry changed in a way that can take over an account',
      'The attribute lets someone log in as, or act for, this account without knowing its password.',
      'Confirm the change with the directory team and undo it if nobody knows about it.',{'Directory changed','Computer changed'})
def _(v):
    # Whoever may change these two entries controls every administrator account.
    if v.get('attributeldapdisplayname').lower()=='ntsecuritydescriptor':
        return v.f.get('operationtype','%%14674')=='%%14674' and not v.get('subjectusername').endswith('$') and (v.get('objectdn').lower().startswith('cn=adminsdholder,') or v.get('objectclass').lower()=='domaindns')
    if v.kind=='Computer changed':
        return v.get('allowedtodelegateto') not in ('','-')
    return v.f.get('operationtype','%%14674')=='%%14674' and v.get('attributeldapdisplayname').lower() in ('msds-keycredentiallink','msds-allowedtoactonbehalfofotheridentity','msds-allowedtodelegateto','scriptpath','sidhistory') \
        and not (v.get('attributeldapdisplayname').lower()=='msds-keycredentiallink' and v.get('subjectusername').endswith('$') )

@rule('RL85',MEDIUM,'T1136.002','Computer account created by a person',
      'By default any user may add computers. Attack tools use that to get an account of their own.',
      'Check whether a real computer joined at that time.',{'Computer created'})
def _(v): return not v.get('subjectusername').endswith('$')

@rule('RL86',HIGH,'T1134.005','Hidden rights or recovery password changed on a domain controller',
      'Extra identities were attached to an account, or the recovery password was set.',
      'Both are rare. Confirm it with the directory team.',{'Identity history added','Recovery password set'})
def _(v): return True

@rule('RL100',HIGH,'T1649','Certificate requested in the name of somebody else',
      'The request asks for a login certificate for another account.',
      'Revoke the certificate if it was not planned, and fix the template that allowed it.',{'Certificate requested','Certificate issued'})
def _(v):
    asked=re.search(r'(?:upn=|san:.*?)([\w.-]+)@',v.get('attributes').lower()) or re.search(r'principal name=([\w.-]+)@',v.get('subjectalternativename').lower())
    who=v.get('requester').lower().split('\\')[-1].rstrip('$')
    return asked and who and asked[1]!=who

@rule('RL87',MEDIUM,'T1070.006','Clock changed by more than five minutes',
      'Times before and after this record do not fit together. Empty batteries, virtual machines and travel cause it too.',
      'Use the hunt called clock to see where the order breaks.',{'Clock changed'})
def _(v):
    try:
        return int(v.get('moved') or 0)>300 and not re.search(r'\\(?:vmtoolsd|vboxservice|msoobe)\.exe$',v.path)
    except ValueError:
        return False

@rule('RL103',HIGH,'T1003.003','Copy of the directory database made',
      'The database engine recorded a copy or move of ntds.dit, which holds all domain passwords. Backup software does this too.',
      'If it was not a backup, treat all domain passwords as exposed.',{'Database created','Database moved'})
def _(v): return re.search(r'ntds\.dit',v.get('targetfilename'),re.I) and not re.search(r'^c:\\windows\\ntds\\ntds\.dit$',v.get('targetfilename').lower())

@rule('RL102',MEDIUM,'T1204','Windows refused to run a program',
      'A rule about allowed programs stopped this one.',
      'Check where the file came from. Then look for a second try in another way.',{'Program blocked','Program file blocked'})
def _(v): return True

@rule('RL98',HIGH,'T1562.001','Security software found something and could not remove it',
      'Microsoft Defender says the clean-up failed, or its history was cleared.',
      'Take the machine off the network and check the file by hand.',{'Malware not removed','Protection history cleared'})
def _(v): return True

# Directory, database, mail and name server records

@rule('RL133',MEDIUM,'T1098','Account added itself to a group',
      'The person who made the change is also the one who gained from it.',
      'Ask who approved it, and check what the group gives access to.',{'Group member added'})
def _(v): return v.get('membersid') not in ('','-') and v.get('membersid')==v.get('subjectusersid')

WEAKER={'%%2082':'works without a password','%%2091':'keeps its password in a readable form','%%2093':'may act for other accounts','%%2096':'gives out tickets without a password check','%%2098':'may act for other accounts'}
@rule('RL134',MEDIUM,'T1098','Account settings made weaker',
      'The account now works without a password, hands out tickets that can be guessed offline, or may act for others.',
      'Ask why it was needed. Set it back if nobody knows.',{'Account changed','Computer changed'})
def _(v): return not v.get('subjectusername').endswith('$') and any(x in WEAKER for x in v.get('useraccountcontrol').split())

@rule('RL135',MEDIUM,'T1558.003','Service name put on a personal account',
      'Anyone in the domain can then ask for a ticket and try to guess the password of that account offline.',
      'Check whether a service really runs under this account. Remove the name if not.',{'Directory changed'})
def _(v): return v.get('attributeldapdisplayname').lower()=='serviceprincipalname' and v.get('objectclass').lower()=='user' and v.f.get('operationtype','%%14674')=='%%14674' and not v.get('subjectusername').endswith('$')

@rule('RL136',HIGH,'T1207','Machine registered as a domain controller by a person',
      'A machine that pretends to be a domain controller can change any account without a normal record of it.',
      'Confirm that a new domain controller was planned. If not, compare the directory with a backup.',{'Directory changed','Directory access','Directory entry created'})
def _(v):
    if v.get('subjectusername').endswith('$'):
        return False
    if v.kind=='Directory changed':
        return v.get('attributeldapdisplayname').lower()=='serviceprincipalname' and v.f.get('operationtype','%%14674')=='%%14674' and re.search(r'^(?:gc/|e3514235-4b06-11d1-ab04-00c04fc2dcd2/)',v.get('attributevalue').lower())
    if v.kind=='Directory entry created':
        return v.get('objectclass').lower() in ('ntdsdsa','server') and 'cn=sites,cn=configuration' in v.get('objectdn').lower()
    # Create or delete rights used on the entry that describes a domain controller.
    try:
        return 'f0f8ffab-1191-11d0-a060-00aa006c33ed' in v.get('objecttype').lower() and int(v.get('accessmask') or '0',0)&0x10001
    except ValueError:
        return False

@rule('RL137',LOW,'T1484.001','Group policy changed',
      'A policy can run programs on every machine it applies to. Administrators change policies as part of their work.',
      'Compare the policy with its last backup.',{'Directory changed'})
def _(v): return v.get('objectclass').lower()=='grouppolicycontainer' and v.get('attributeldapdisplayname').lower() in ('versionnumber','gpcmachineextensionnames','gpcuserextensionnames') and v.f.get('operationtype','%%14674')=='%%14674'

@rule('RL138',MEDIUM,'T1484.002','Trust with another domain added',
      'Accounts from the other domain may now be let in here.',
      'Confirm it with the directory team.',{'Trust added'})
def _(v): return True

@rule('RL139',HIGH,'T1563.002','Remote session of somebody else taken over',
      'The session was moved to another screen without its password. This works when the command runs as the system itself.',
      'Call the person whose session it was and check what was done in it.',START)
def _(v): return v.name=='tscon.exe' and re.search(r'/dest:(?!console)',v.cmd)

@rule('RL140',MEDIUM,'T1021.003','Management console started for control from elsewhere',
      'Windows started the console for another program, often on another machine, not for a person at the screen.',
      'Look for a login from another machine just before, and for programs started by mmc.exe.',START)
def _(v): return v.name=='mmc.exe' and re.search(r'mmc\.exe"? -embedding *$',v.cmd)

@rule('RL141',MEDIUM,'T1543.003','Service created for or pointed to an unusual program',
      'The program of the service is not in the usual folders, or it is a command tool.',
      'Read the full path of the service and check the file.',START|SCRIPT)
def _(v):
    m=re.search(r'\bsc(?:\.exe)?"? (?:\\\\\S+ )?(?:create|config) .*?\bbinpath= ?(.+)|\bnew-service\b.*-binarypathname[ :]+(.+)|\\services\\[^\\]+?["\']? .*\bimagepath\b.*(?:-value|/d) +(.+)',v.script())
    path=(next(x for x in m.groups() if x) if m else '').lstrip('\'"\\ ')
    if not path or re.match(r'[$(]|type=',path):
        return False
    return ODD(path) or re.match(r'\S*\b(?:nc|ncat|netcat)\d*(?:\.exe)?\b.* -e',path) or not re.match(r'(?:\\?\?*\\)?(?:[a-z]:\\(?:program files|windows|progra~)|%(?:programfiles|windir|systemroot|programw6432)|systemroot|system32|syswow64)',path)

@rule('RL142',MEDIUM,'T1197','Program or script fetched with the transfer service',
      'Windows update traffic uses the same service, so the download blends in. Some setup scripts use it as well.',
      'Check the address and the saved file, and whether it ran.',START|SCRIPT)
def _(v):
    s=v.script()
    return v.kind in SCRIPT and re.search(r'start-bitstransfer\b.*https?://.*\.(?:ps1|bat|vbs|hta|exe|dll|scr)\b',s) and not re.search(r'\bfunction ',s) or v.name=='bitsadmin.exe' and re.search(r'/(?:transfer|addfile)\b.*https?://',v.cmd)

@rule('RL143',HIGH,'T1068','Printer port that writes a program file',
      'A weakness in the Windows print service lets such a port write files anywhere.',
      'Remove the port, check the file it names and install the missing updates.',SCRIPT|START|REG)
def _(v):
    if v.kind in REG:
        return re.search(r'\\currentversion\\ports\\[^\0]*\\[^\\]*\.(?:dll|exe|sys)$',v.get('targetobject').lower())
    return re.search(r'add-printerport\b.*-name[ :]+["\']?\S*\\\S*\.(?:dll|exe|sys|bat|ps1)\b',v.script())

@rule('RL144',HIGH,'T1210','Machine password reset without a login',
      'Somebody without an account changed the password of a computer. A known weakness of domain controllers allows this.',
      'Treat the domain as taken over until you know better. Check that all domain controllers are updated.',{'Computer changed'})
def _(v): return v.get('subjectusername').lower()=='anonymous logon' and v.get('passwordlastset') not in ('','-')

@rule('RL145',HIGH,'T1574','Name server told to load an extra library',
      'The DNS service runs on domain controllers with full rights, and the library gets the same rights.',
      'Check the setting ServerLevelPluginDll and the file it names.',{'DNS library failed','DNS library loaded'}|REG|START)
def _(v):
    if v.kind in REG:
        return v.get('targetobject').lower().endswith('\\services\\dns\\parameters\\serverlevelplugindll') and v.get('details') not in ('','(Empty)')
    return v.kind not in START or re.search(r'dnscmd\S* .*/serverlevelplugindll +\S',v.cmd)

@rule('RL146',MEDIUM,'T1557','Name entry that answers for every name',
      'A wildcard entry sends all unknown names to one address, which can catch logins meant for other machines.',
      'Check the address and who added it.',{'DNS entry created'})
def _(v): return v.get('name').startswith('*')

@rule('RL147',HIGH,'T1098','Database account or role given more rights',
      'A disabled administrator login was switched on, or a login was put in a powerful role.',
      'Confirm it with whoever runs the database.',{'Database change'})
def _(v):
    s=v.get('message').lower()
    return re.search(r'alter login \[?sa\]? enable|alter server role \[?(?:sysadmin|securityadmin|serveradmin)\]? add member|sp_addsrvrolemember|alter role \[?(?:db_owner|db_securityadmin|db_accessadmin)\]? add member|grant (?:control server|impersonate any login)',s)

@rule('RL148',MEDIUM,'T1505.001','Database started in single-user mode',
      'In this mode any administrator of the machine becomes administrator of the database. It is also used for repairs.',
      'Check who restarted the database and why.',{'Database started'})
def _(v): return re.search(r'(?:^|\s)-m\b',v.get('message'))

@rule('RL149',HIGH,'T1505.002','Mail server add-on installed or mailbox taken out',
      'An add-on sees every message that passes. An export copies a whole mailbox to a file.',
      'Check the file it names and the account that ran the command.',{'Mail server command'}|SCRIPT)
def _(v): return re.search(r'^(?:install-transportagent|new-mailboxexportrequest|new-managementroleassignment\b.*impersonation)\b',(v.get('message') or v.script()).lower().strip())

@rule('RL150',MEDIUM,'T1505.002','Mail server add-on list edited',
      'The file decides which add-ons see every message. Updates and installed add-ons change it too.',
      'Compare the list with a known good one.',FILE)
def _(v): return re.search(r'\\transportroles\\(?:shared|agents)\\[^\\]*agents\.config$',v.get('targetfilename').lower()) and not re.search(r'\\(?:msiexec|setup|exsetup|exsetupui|w3wp)\.exe$',v.path)

@rule('RL151',MEDIUM,'T1649','Rights on the certificate authority changed',
      'Whoever manages it can hand out certificates that work as a login for any account.',
      'Read the new rights. Nobody but the certificate team should be in the list.',{'Certificate authority changed'})
def _(v): return True

# Linux and containers

@rule('RL104',MEDIUM,'T1547.006','Kernel module loaded by hand',
      'Modules run with full control. Drivers built on the machine are the usual harmless case.',
      'Find the file and where it came from.',PROGRAM)
def _(v): return not v.win and re.search(r'(?:^|/)insmod \S|(?:^|/)modprobe .*(?:/tmp|/dev/shm|/home|-d )',v.cmd)

@rule('RL105',MEDIUM,'T1548.001','Program given the rights of its owner',
      'Anyone who starts this file now gets more rights than they have.',
      'Check the file. Remove the mark if no package needs it.',PROGRAM)
def _(v): return not v.win and v.get('parentimage').split('/')[-1] not in MANAGERS and (re.search(r'(?:^|/)chmod (?:-\w+ )*(?:[0-7]?[4-7][0-7]{3}|[ugo]*\+[rwx]*s) ',v.cmd) and not re.search(r'chmod (?:-\w+ )*0?[0-7]{3} ',v.cmd)
                               or re.search(r'(?:^|/)setcap \S*cap_(?:setuid|sys_admin|dac_\w+|sys_ptrace)',v.cmd))

@rule('RL106',HIGH,'T1574.006','Library forced into every program',
      'The setting makes programs load extra code first. Some profiling tools use it for one program only.',
      'Read /etc/ld.so.preload and check the library.',PROGRAM|FILE)
def _(v):
    if v.kind in FILE:
        return v.get('targetfilename')=='/etc/ld.so.preload' and v.name not in MANAGERS
    return not v.win and re.search(r'(?:>|tee(?: -a)?|cp \S+|mv \S+) ?/etc/ld\.so\.preload|ld_preload=/(?:tmp|var/tmp|dev/shm|home)/',v.cmd)

@rule('RL108',MEDIUM,'T1222.002','File locked against changes',
      'Even the administrator cannot change or delete a file with this mark until it is removed.',
      'Check which file it is. lsattr shows the mark.',PROGRAM)
def _(v): return not v.win and re.search(r'(?:^|/)chattr (?:-\w+ )*[+=]\w*[ia]',v.cmd)

@rule('RL109',HIGH,'T1496','Coin mining software',
      'The name or address belongs to software that uses the processor to earn coins.',
      'Stop it, then find out how it got in. It is rarely the only problem.',PROGRAM|SCRIPT|{'DNS query'})
def _(v):
    if v.kind=='DNS query':
        return re.search(r'(?:^|\.)(?:minexmr\.com|supportxmr\.com|nanopool\.org|moneroocean\.stream|hashvault\.pro|2miners\.com|f2pool\.com|minergate\.com|xmrpool\.eu|c3pool\.(?:com|org))$',v.get('queryname').lower())
    return re.search(r'stratum\+(?:tcp|ssl|tls)://|\bxmrig\b|\bminerd\b|--donate-level|\bcpuminer\b|\bnbminer\b|\bkdevtmpfsi\b|--algo[= ]\S*(?:rx/0|randomx|cryptonight)',v.script())

@rule('RL110',HIGH,'T1611','Container started with control over the host',
      'The container can reach the whole machine. Some monitoring containers need this.',
      'Check the image and who started it.',PROGRAM)
def _(v): return not v.win and (re.search(r'\b(?:docker|podman|nerdctl)\b.* run\b.*(?:--privileged|\s-v ?/:|--volume[= ]/:|--pid[= ]host|source=/,)',v.cmd) or re.search(r'(?:^|/)nsenter\b.*(?:-t|--target)[= ]?1\b',v.cmd)
                               or re.search(r'release_agent|/proc/1/root/',v.cmd) and v.name not in ('ls','stat'))

@rule('RL111',HIGH,'T1552.005','Cloud access keys requested or read',
      'The command asks the cloud provider for the keys of this machine, or reads a saved key file. Cloud tools do the first by themselves.',
      'Check who ran it. Replace the keys if you cannot explain it.',PROGRAM|SCRIPT)
def _(v):
    s=v.script()
    return (v.kind in SCRIPT or v.name.removesuffix('.exe') in ('curl','wget','powershell','pwsh','python','python3','nc','bash','sh','sudo')) and re.search(r'169\.254\.169\.254/.*(?:credential|token|user-data)|metadata\.google\.internal/.*token',s) \
        or v.kind in PROGRAM and reader(v) and re.search(r'/\.aws/credentials\b|/\.kube/config\b|/\.azure/\S*token|/\.config/gcloud/\S*(?:credentials|tokens)|/serviceaccount/token\b',v.cmd)

TOOLS=rx(r'(?:^|[\\/ "\'=])(?:linpeas|winpeas\w*|linenum|pspy(?:32|64)?s?|linux-exploit-suggester|lse\.sh|seatbelt|sharpup|rubeus|certify|certipy(?:-ad)?|sharphound|azurehound|bloodhound(?:-python)?|crackmapexec|netexec|nxc|secretsdump|psexec\.py|wmiexec|smbexec|atexec|dcomexec|ntlmrelayx|petitpotam|coercer|responder|kerbrute|lazagne|pypykatz|sharpview|inveigh|snaffler|sharpdpapi|evil-winrm|hydra|medusa|sqlmap|msfconsole|msfvenom|sliver-client|godpotato\w*|juicypotato\w*|printspoofer\w*|sweetpotato|roguepotato)(?:\.exe|\.py|\.sh|\.ps1)?(?:["\' ]|$)')
@rule('RL112',HIGH,'T1588.002','Well-known security testing tool ran',
      'The name belongs to a tool used in break-ins and in permitted tests. Names can be shared by other software.',
      'Ask whether a test was planned. If not, treat it as real.',PROGRAM|SERVICE|REG)
def _(v):
    if v.kind in SERVICE|REG:
        return re.search(r'\bmimi(?:katz|drv)\b',v.get('servicename').lower()+' '+v.get('imagepath').lower()) or re.search(r'\\services\\mimi(?:katz|drv)\\',v.get('targetobject').lower())
    return TOOLS(v.name) or v.name in COMMAND|{'sh','bash','dash','zsh','python','python3','perl','sudo'} and not v.cmd.startswith(('grep','man ')) and TOOLS(' '.join(v.cmd.split(' ')[:4]))

@rule('RL113',MEDIUM,'T1053.003','Scheduled job sent in from another command',
      'The list of scheduled jobs was replaced without an editor. Setup scripts do this too.',
      'Read the list with crontab -l for every user.',PROGRAM)
def _(v): return not v.win and (re.search(r'\| *(?:sudo )?crontab -(?:\s|$|;)',v.cmd) or re.search(r'(?:^|/)crontab (?:-u \S+ )?/(?:tmp|var/tmp|dev/shm)/',v.cmd) or re.search(r'(?:>|tee(?: -a)?) ?/(?:etc/cron|var/spool/cron)',v.cmd))

@rule('RL114',HIGH,'T1140','Hidden text decoded and run',
      'Encoded text was turned back into commands and given to a shell straight away.',
      'Decode the text yourself and read it.',PROGRAM|{'Scheduled command'})
def _(v): return not v.win and re.search(r'base64 (?:-\w*d\w*|--decode)[^|;]{0,200}\| *(?:sudo )?(?:\S*/)?(?:ba|da|z)?sh\b|\| *base64 (?:-\w*d\w*|--decode) *\| *(?:sudo )?(?:\S*/)?(?:(?:ba|da|z)?sh|python3?|perl)\b|xxd -\w*r\w*[^|;]{0,200}\| *(?:ba|da|z)?sh\b',v.cmd)

@rule('RL115',HIGH,'T1053.003','Scheduled job downloads or hides something',
      'A job that runs by itself fetches content from the network or works from a temporary folder.',
      'Read the whole job and the file it runs.',{'Scheduled command'})
def _(v): return re.search(r'\b(?:curl|wget)\b[^|;&]*\| *\S*sh\b|/dev/(?:tcp|shm)/|(?:^|[ ;&])/(?:tmp|var/tmp)/\S|base64 -\w*d|/\.[^/ ]+/\S+\.sh',v.cmd)

@rule('RL118',MEDIUM,'T1548.003','Administrator rights asked for and refused',
      'Someone without permission tried to run a command as another user, or kept typing a wrong password.',
      'Ask the person. A taken-over account often tries this first.',{'Privilege check failed'})
def _(v): return re.search(r'not in sudoers|not allowed|3 incorrect',v.get('note'),re.I)

# Web requests

PROBE=rx(r'(?:\.\./){2,}|\.\.\\\.\.\\|/etc/(?:passwd|shadow)|\bunion\b.{1,40}\bselect\b|\bselect\b.{1,80}\bfrom\b.{0,40}information_schema|\bsleep\(\d|benchmark\(|\bor\b 1=1|xp_cmdshell|'
        r'\$\{(?:jndi|[a-z:]*\$\{)|<script\b|php://(?:input|filter)|(?:;|\||`|\$\()\s?(?:id|whoami|wget|curl|cat|bash|sh|nc)\b|/wp-config\.php\.|/\.(?:env|git/config|aws/credentials)\b|cmd\.exe|/bin/(?:ba)?sh')
def asked(v): return unquote_plus(unquote_plus(v.get('url'),errors='replace'),errors='replace')[:4000]
@rule('RL116',LOW,'T1190','Web request that probes for a weakness',
      'The address contains pieces used to test for holes. Machines on the internet receive these all day.',
      'Most fail. See whether RL117 shows the same address getting an answer.',{'Web request'})
def _(v): return (PROBE(asked(v)) or '${jndi:' in (v.get('useragent')+v.get('referer')).lower()) and not v.get('status').startswith('2')

@rule('RL117',MEDIUM,'T1190','Web request that probes for a weakness got a normal answer',
      'The server answered as if nothing was wrong. It may have ignored the strange part, or acted on it.',
      'Repeat the request on a test copy and read the answer. Check what the server did at that time.',{'Web request'})
def _(v): return v.get('status').startswith('2') and (PROBE(asked(v)) or '${jndi:' in (v.get('useragent')+v.get('referer')).lower())

@rule('RL119',HIGH,'T1505.003','Web page asked to run a system command',
      'A script on the website received a command as part of the address and answered.',
      'Read that script file now. It may have been planted.',{'Web request'})
def _(v): return v.get('status').startswith('2') and re.search(r'\.(?:php\d?|phtml|aspx?|ashx|jspx?|cfm|cgi|pl)\b[^?]*\?(?:.*&)?(?:cmd|exec|command|execute|c|shell|run|do|0|1)=(?:"|\')?(?:whoami|id|ls|dir|cat|type|net|ipconfig|ifconfig|uname|pwd|powershell|cmd|wget|curl|nc|bash|sh|systeminfo|tasklist|ps|certutil|echo)(?:\.exe)?(?:[ &;|/]|$)',asked(v).lower())

# Checks over several records

def windows(rows,width):
    """Runs of (seconds, ...) rows that fit into width seconds: yields each start and end."""
    rows.sort(key=lambda r:r[0])
    first=0
    for i,row in enumerate(rows):
        while row[0]-rows[first][0]>width:
            first+=1
        yield first,i+1

@sequence('RL75',HIGH,'T1486','Many files rewritten with a new ending',
          'One program created files with the same unusual ending in several folders.',
          'Disconnect the machine now and protect the backups. Then find the program.')
def _(events):
    groups=defaultdict(list)
    for e in events:
        if e['kind'] in FILE:
            name=e['fields'].get('targetfilename','')
            m=re.search(r'\.(?:docx?|xlsx?|pptx?|pdf|jpe?g|png|txt|csv|zip|sql|mdb|bak|pst|db|html?)\.([\w-]{2,20})$',name,re.I)
            if m and m[1].lower() not in ('tmp','bak','lnk','gz','zip','partial','crdownload','part','download','swp','old','asc','sig','xz','br'):
                groups[e['host'],e['fields'].get('image',''),m[1].lower()].append((seconds(e),e['event'],re.split(r'[\\/][^\\/]*$',name)[0].lower()))
    for (host,image,ending),rows in groups.items():
        for a,b in windows(rows,600):
            if b-a>=20 and len({r[2] for r in rows[a:b]})>=2:
                yield f'{base(image)} wrote {len(rows)} files ending in .{ending} on {host}.',[r[1] for r in rows[:400]]
                break

NOTE=rx(r'^(?:[!_#+]*(?:readme|read_me|how[_ -]?to|decrypt|restore|recover|unlock|help)[\w !#+-]*|[\w !#+-]*(?:decrypt|restore|recover|unlock)[\w !#+-]*(?:files?|data|instructions?|readme|note)[\w !#+-]*)\.(?:txt|hta|html?|rtf)$')
@sequence('RL76',HIGH,'T1486','Same instruction note left in many folders',
          'One program wrote a file called something like "how to recover" into several folders.',
          'Disconnect the machine now and do not delete the notes. They help to identify the attack.')
def _(events):
    groups=defaultdict(dict)
    for e in events:
        if e['kind'] in FILE:
            *folder,name=re.split(r'[\\/]',e['fields'].get('targetfilename',''))
            if NOTE(name) and name.lower() not in ('readme.txt','readme.html','readme.htm','help.html','help.htm','help.txt'):
                groups[e['host'],e['fields'].get('image',''),name.lower()].setdefault('/'.join(folder).lower(),e['event'])
    for (host,image,name),folders in groups.items():
        if len(folders)>=4:
            yield f'{base(image)} wrote {name} into {len(folders)} folders on {host}.',list(folders.values())[:400]

@sequence('RL120',HIGH,'T1021','One account logged in to many machines in a short time',
          'Needs logs from several machines. Scanners, backups and management tools do this by design.',
          'Check whether the account belongs to such a tool. If it is a person, call them.')
def _(events):
    groups=defaultdict(list)
    for e in events:
        f=e['fields']
        if e['kind']=='Login accepted' and f.get('logontype') in ('3','10','ssh') and f.get('sourceip') not in ('','-',None,'127.0.0.1','::1'):
            who=(f.get('targetusername') or f.get('user') or '').lower()
            if who and not who.endswith('$') and who not in ('-','anonymous logon'):
                groups[who,f['sourceip']].append((seconds(e),e['event'],e['host']))
    for (who,source),rows in groups.items():
        best=None
        for a,b in windows(rows,900):
            hosts={r[2] for r in rows[a:b]}
            if len(hosts)>=5 and (not best or len(hosts)>best[0]):
                best=len(hosts),[r[1] for r in rows[a:b]]
        if best:
            yield f'{who} reached {best[0]} machines from {source} within fifteen minutes.',best[1]

@sequence('RL126',MEDIUM,'T1018','One program contacted many machines in the network',
          'It reached many different inside addresses on the same port within five minutes. Network monitors and print software do this.',
          'Check the program. Look for logins on the machines it reached.')
def _(events):
    groups=defaultdict(list)
    for e in events:
        f=e['fields']
        where=f.get('destinationip','')
        if e['kind']=='Connection' and f.get('initiated','true').lower()=='true' and re.match(r'(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.',where) and f.get('destinationport') not in ('53','137','138','1900','5353','3702','5355'):
            groups[e['host'],f.get('image',''),f.get('destinationport','')].append((seconds(e),e['event'],where))
    for (host,image,port),rows in groups.items():
        best=None
        for a,b in windows(rows,300):
            n=len({r[2] for r in rows[a:b]})
            if n>=8 and (not best or n>best[0]):
                best=n,[r[1] for r in rows[a:b]]
        if best:
            yield f'{base(image) or "A program"} on {host} reached {best[0]} addresses on port {port}.',best[1][:400]

@sequence('RL121',MEDIUM,'T1071','Command tool or user-folder program calls out on a clock',
          'The contacts come at almost even gaps. Updaters and chat programs in user folders do this too.',
          'Look up the address and the program. The hunt called beacons lists all of them.')
def _(events):
    import hunts
    for shown,es,n,beat in hunts.steady(events,10):
        image=es[0]['fields'].get('image','').lower()
        if re.search(USERDIR+r'|^/(?:tmp|var/tmp|dev/shm|home)/',image) and not re.search(r'\\appdata\\local\\(?:microsoft|google|programs|discord|slack)|^c:\\programdata\\microsoft\\',image) or base(image) in COMMAND|{'rundll32.exe','regsvr32.exe','mshta.exe','wscript.exe','cscript.exe','bash','sh','nc'}:
            yield f'{shown[1]} contacted {shown[2]} {n} times, every {shown[4]}, with {shown[5]} spread.',[e['event'] for e in es[:400]]

@sequence('RL152',MEDIUM,'T1018','One account reached for many machines at once',
          'It asked for tickets to, or opened the shares of, many machines within two minutes. Backup and management tools do this by design.',
          'Check whether the account belongs to such a tool. If it is a person, ask them.')
def _(events):
    groups=defaultdict(list)
    for e in events:
        f=e['fields']
        who=(f.get('targetusername') if e['kind']=='Kerberos service ticket' else f.get('subjectusername') or '').lower()
        if not who or who.split('@')[0].endswith('$') or f.get('sourceip','') in ('','-','127.0.0.1','::1'):
            continue
        if e['kind']=='Kerberos service ticket' and f.get('servicename','').endswith('$') and f.get('status','0x0')=='0x0':
            groups['tickets',who,f['sourceip']].append((seconds(e),e['event'],f['servicename'].lower()))
        elif e['kind']=='Share access' and f.get('sharename','').lower().endswith('\\ipc$'):
            groups['shares',who,f['sourceip']].append((seconds(e),e['event'],e['host']))
    for (what,who,source),rows in groups.items():
        best=None
        for a,b in windows(rows,120):
            names={r[2] for r in rows[a:b]}
            if len(names)>=(8 if what=='tickets' else 5) and (not best or len(names)>best[0]):
                best=len(names),[r[1] for r in rows[a:b]]
        if best:
            yield f'{who} at {source}: {what} of {best[0]} machines within two minutes.',best[1][:400]

@sequence('RL122',HIGH,'T1558.003','One account asked for many service tickets',
          'Old-style tickets for many services can be taken away and guessed offline. Some scanners do it too.',
          'Change the passwords of the service accounts to long random ones.')
def _(events):
    groups=defaultdict(list)
    for e in events:
        f=e['fields']
        name=f.get('servicename','').lower()
        if e['kind']=='Kerberos service ticket' and f.get('ticketencryptiontype','').lower() in ('0x17','0x18') and not name.endswith('$') and name!='krbtgt':
            groups[e['host'],(f.get('targetusername') or '').lower()].append((seconds(e),e['event'],name))
    for (host,who),rows in groups.items():
        best=None
        for a,b in windows(rows,300):
            names={r[2] for r in rows[a:b]}
            if len(names)>=4 and (not best or len(names)>best[0]):
                best=len(names),[r[1] for r in rows[a:b]]
        if best:
            yield f'{who or "An account"} asked for {best[0]} different services within five minutes.',best[1]

@sequence('RL123',HIGH,'T1136','Account created and deleted again within a day',
          'Short-lived accounts are rare outside of tests.',
          'Look at every login of that account in between.')
def _(events):
    made={}
    for e in sorted((e for e in events if e['kind'] in ('Account created','Account deleted')),key=lambda e:(e['time'],e['event'])):
        f=e['fields']
        who=(f.get('targetusername') or f.get('targetuser') or '').lower()
        # Windows makes and removes defaultuser0 during its own setup.
        if not who or who.endswith('$') or re.fullmatch(r'defaultuser\d+',who):
            continue
        if e['kind']=='Account created':
            made[e['host'],who]=e
        elif (e['host'],who) in made:
            first=made.pop((e['host'],who))
            if seconds(e)-seconds(first)<=86400:
                yield f'{who} existed for {int((seconds(e)-seconds(first))//60)} minutes on {e["host"]}.',[first['event'],e['event']]

@sequence('RL124',MEDIUM,'T1595','One address asked for many pages that do not exist',
          'A scanner is looking for known pages. Broken links from one site can do it too.',
          'See what the same address got an answer for.')
def _(events):
    groups=defaultdict(list)
    for e in events:
        if e['kind']=='Web request' and e['fields'].get('status') in ('404','403','400'):
            groups[e['host'],e['fields'].get('sourceip','')].append((seconds(e),e['event'],e['fields'].get('page','')))
    for (host,source),rows in groups.items():
        for a,b in windows(rows,600):
            if b-a>=30 and len({r[2] for r in rows[a:b]})>=25:
                yield f'{source} asked for {len({r[2] for r in rows})} missing pages on {host}.',[r[1] for r in rows[:400]]
                break

@sequence('RL125',MEDIUM,'T1110','Several accounts locked out in a short time',
          'Too many wrong passwords on many accounts. A changed password in a shared script can cause it.',
          'Find the computer named in the records.')
def _(events):
    groups=defaultdict(list)
    for e in events:
        if e['kind']=='Account locked':
            groups[e['host']].append((seconds(e),e['event'],e['fields'].get('targetusername','').lower()))
    for host,rows in groups.items():
        for a,b in windows(rows,1800):
            if len({r[2] for r in rows[a:b]})>=4:
                yield f'{len({r[2] for r in rows})} accounts were locked on {host}.',[r[1] for r in rows[:400]]
                break

def sequences(events):
    rows=list(events.values())
    for s in SEQUENCES:
        for text,numbers in s['fn'](rows):
            yield dict(rule=s['id'],level=s['level'],technique=s['technique'],title=s['title'],reason=text+' '+s['why'],check=s['check'],evidence=numbers)
