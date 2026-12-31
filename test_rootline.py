import unittest, tempfile, subprocess, sys, json
from pathlib import Path
from rootline import read, trace, render
from investigate import analyze, safe, report_html

def event(g,parent=0,kind=1,t=1,host='lab',linux=False,extra=''):
    provider = 'Linux-Sysmon' if linux else 'Microsoft-Windows-Sysmon'
    image = (['','/usr/bin/bash','/usr/bin/python3','/usr/bin/curl'] if linux else
             ['','C:\\Windows\\explorer.exe','C:\\Tools\\sync.exe','C:\\Tools\\fetch.exe'])[g]
    return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{provider}"/><EventID>{kind}</EventID><TimeCreated SystemTime="2026-10-01T12:00:{t:02d}.0000000Z"/><Computer>{host}</Computer></System><EventData><Data Name="ProcessGuid">{{00000000-0000-4000-8000-{g:012d}}}</Data><Data Name="ParentProcessGuid">{{00000000-0000-4000-8000-{parent:012d}}}</Data><Data Name="ProcessId">{70+g}</Data><Data Name="Image">{image}</Data>{extra}</EventData></Event>"""

def demo(linux):
    def row(*args,**kw):
        return event(*args,linux=linux,**kw)
    records = [row(1),row(2,1,t=2),row(3,2,t=3),
               row(3,kind=3,t=4,extra='<Data Name="Initiated">true</Data><Data Name="DestinationIp">192.0.2.45</Data><Data Name="DestinationPort">443</Data>'),
               row(3,kind=11,t=5,extra='<Data Name="TargetFilename">'+('/tmp/sample' if linux else 'C:\\Temp\\sample')+'</Data>')]
    if linux:
        return '\n'.join('Oct 01 12:00:06 lab sysmon[42]: '+r for r in records)
    return '<Events>'+''.join(records)+'</Events>'

class Tests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path=Path(d.name)/'data.xml'
    def parse(self,data,encoding='utf8'):
        self.path.write_text(data,encoding=encoding)
        return read(self.path)[0]
    def test_windows(self):
        r=trace(self.parse(demo(False),'utf-16'),4)
        self.assertEqual([e['event'] for e in r['lineage']],[1,2,3])
    def test_linux(self):
        r=trace(self.parse(demo(True)),2)
        self.assertEqual([e['event'] for e in r['activity']],[2,3,4,5])
    def test_host_and_pid(self):
        r=trace(self.parse(event(1,host='other')+event(3).replace(">73<",">72<")+event(2,1)),3)
        self.assertEqual(len(r['lineage']),1)
    def test_cycle(self):
        self.assertIn('Cycle',trace(self.parse(event(1,2)+event(2,1)),2)['boundary'])
    def test_duplicate(self):
        self.assertFalse(trace(self.parse(event(1)*2),1)['lineage'])
    def test_late_parent(self):
        self.assertIn('after',trace(self.parse(event(2,1)+event(1,t=3)),1)['boundary'])
    def test_exit(self):
        self.assertIn('Exit',trace(self.parse(event(1)+event(1,kind=5,t=2)+event(2,1,t=3)),3)['boundary'])
    def test_truncated(self):
        with self.assertRaises(ValueError):
            self.parse(event(1)+'<Event>')
    def test_html(self):
        self.assertNotIn('<script>',safe("<script>"))
    def test_cli(self):
        self.parse(demo(True))
        cmd=[sys.executable,'rootline.py',str(self.path),'--event','4','--json','--html',str(self.path)+'.html']
        r=subprocess.run(cmd,capture_output=True,check=True)
        self.assertEqual(json.loads(r.stdout)['focus'],4)
        self.assertIn(b'ROOTLINE',r.stderr)
        self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0)
    def test_missing_start(self):
        r=trace(self.parse(event(1,kind=3)+event(2,1)),1)
        self.assertEqual(len(r['activity']),1)
    def test_entity(self):
        with self.assertRaises(ValueError):
            self.parse('<!DOCTYPE x>'+event(1))

class Triage(unittest.TestCase):
    def scan(self,s):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'in.xml'
            p.write_text(s)
            return analyze(read(p)[0])
    def test_sequence(self):
        self.assertEqual(self.scan(demo(False))[0]['evidence'],[4,5])
    def test_inbound(self):
        self.assertFalse(self.scan(demo(True).replace('true','false')))
    def test_stale(self):
        self.assertFalse(self.scan(demo(True).replace('12:00:05','12:02:05')))
    def test_tied(self):
        self.assertFalse(self.scan(demo(True).replace('12:00:05','12:00:04')))
    def test_cross_process(self):
        self.assertFalse(self.scan(demo(True).replace('000000000003}</Data><Data Name="ParentProcessGuid">{00000000-0000-4000-8000-000000000000}</Data><Data Name="ProcessId">73</Data><Data Name="Image">/usr/bin/curl</Data><Data Name="TargetFilename"', '000000000002}</Data><Data Name="TargetFilename"')))
    def test_repeat(self):
        self.assertFalse(self.scan(demo(True)+event(3,linux=True)))
    def test_registry(self):
        self.assertEqual(self.scan(event(1,kind=13,extra=r'<Data Name="TargetObject">HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater</Data>'))[0]['rule'],'RL02')
    def test_registry_negative(self):
        self.assertFalse(self.scan(event(1,kind=13,extra=r'<Data Name="TargetObject">HKCU\Other\Run\Updater</Data>')))
    def test_privacy(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'in.xml'
            p.write_text(event(1,extra='<Data Name="CommandLine">secret.pfx</Data><Data Name="User">&lt;script&gt;</Data>').replace('explorer.exe','certutil.exe'))
            ev,r=read(p)
            r.update(trace(ev,1),findings=analyze(ev),source=p.name)
            out=report_html(r,ev,False)
            self.assertIn('RL03',out)
            self.assertNotIn('secret.pfx',out)
            self.assertEqual(out.count('<script>'),1)
if __name__=='__main__': unittest.main()
