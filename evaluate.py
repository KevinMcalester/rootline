"""Explicit scenario-level analyst labels. No external ground truth implied."""
from test_rootline import demo,event
from test_native import logs
from rootline import read,analyze
from pathlib import Path
from tempfile import TemporaryDirectory
from collections import Counter

def registry(key):
    return event(2,kind=13,extra=f'<Data Name="TargetObject">HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\{key}\\Agent</Data>')

def cert(file):
    return event(2,extra=f'<Data Name="CommandLine">certutil.exe {file}</Data>').replace('sync.exe','certutil.exe')

cases=[
 ('RL01',1,'Unapproved transfer',demo(True)),
 ('RL01',1,'Slow unapproved transfer',demo(True).replace('12:00:05','12:03:05')),
 ('RL01',0,'Approved updater',demo(False)),
 ('RL01',0,'Inbound service',demo(False).replace('true','false')),
 ('RL02',1,'Unapproved startup entry',registry('Run')),
 ('RL02',1,'Unauthorized policy startup entry',registry('Policies\\Explorer\\Run')),
 ('RL02',0,'Approved installer',registry('RunOnce')),
 ('RL02',0,'Application preferences',registry('Settings')),
 ('RL03',1,'Unauthorized key bundle inspection',cert('archive.pfx')),
 ('RL03',1,'Unapproved key bundle renamed',cert('archive.bin')),
 ('RL03',0,'Administrator certificate migration',cert('restore.p12')),
 ('RL03',0,'Public certificate',cert('service.cer')),
 ('RL04',1,'Unauthorized login after retries',logs()),
 ('RL04',1,'Stolen credentials accepted first time',logs(0)),
 ('RL04',0,'Owner mistyped password three times',logs(3,90)),
 ('RL04',0,'Two typing mistakes',logs(2)),
 ('RL04',0,'Different account',logs(user='bob')),
 ('RL04',1,'Unauthorized login four failures',logs(4,50)),
 ('RL02',1,'Unauthorized one-time startup',registry('RunOnce')),
 ('RL01',0,'Write before connection',demo(False).replace('12:00:05','12:00:03'))]
totals=Counter()
with TemporaryDirectory() as d:
    p=Path(d)/'scenario'
    for rule,label,name,content in cases:
        p.write_text(content)
        found=any(h['rule']==rule for h in analyze(read(p)[0]))
        result=('T' if found==label else 'F')+('P' if found else 'N')
        totals[result]+=1
        print(rule,result,name)
print(dict(totals))
print('False positive rate %.1f%%'%(100*totals['FP']/(totals['TN']+totals['FP'])))
print('False negative rate %.1f%%'%(100*totals['FN']/(totals['TP']+totals['FN'])))
