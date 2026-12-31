import sys, os, json, hashlib, base64, re, tempfile, subprocess, unittest
from pathlib import Path
import native, rootline

def logs(n=3,end=60,user='alice'):
    rows=[]
    for i in range(n+1):
        status='Failed' if i<n else 'Accepted'
        who='alice' if i<n else user
        t=i if i<n else end
        rows.append(f'2026-01-01T01:{t//60:02d}:{t%60:02d}+00:00 box sshd[33]: {status} password for {who} from 192.0.2.8 port 2222 ssh2')
    return '\n'.join(rows)

def sec(i):
    return f"""<Event><System><Computer>WIN</Computer><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>{4625 if i<4 else 4624}</EventID><TimeCreated SystemTime="2026-03-01T12:01:0{i}Z"/></System><EventData><Data Name="IpAddress">192.0.2.3</Data><Data Name="TargetUserName">operator</Data><Data Name="LogonType">10</Data></EventData></Event>"""

class Native(unittest.TestCase):
    def scan(self,s):
        return native.bursts(native.ssh(s)[0])
    def test_boundary(self):
        self.assertEqual(len(self.scan(logs(end=300))),1)
        self.assertFalse(self.scan(logs(end=301)))
    def test_other_user(self):
        self.assertFalse(self.scan(logs(user='other')))
    def test_other_host(self):
        self.assertFalse(self.scan(logs().replace('box','other',1)))
    def test_other_ip(self):
        self.assertFalse(self.scan(logs().replace('192.0.2.8','192.0.2.9',1)))
    def test_forged_address_in_name(self):
        line=logs(0).replace('Accepted','Failed').replace('alice','invalid user root from 198.51.100.9 port 1 ssh2')
        f=native.ssh(line)[0][1]['fields']
        self.assertEqual((f['sourceip'],f['user']),('192.0.2.8','root from 198.51.100.9 port 1 ssh2'))
    def test_key_login(self):
        ev=native.ssh(logs(0).replace('password','publickey')+': ED25519 SHA256:abc')[0]
        self.assertEqual(ev[1]['fields']['sourceip'],'192.0.2.8')
    def test_odd_names(self):
        for name in ('','a b'):
            self.assertEqual(native.ssh(logs(0).replace('alice',name))[0][1]['fields']['user'],name)
    def test_repeat_summary(self):
        rows=logs(1).splitlines()
        rows.insert(1,rows[0].replace('01:00:00','01:00:05').replace('Failed','message repeated 2 times: [ Failed')+']')
        self.assertEqual(self.scan('\n'.join(rows))[0]['evidence'],[1,2,3])
        self.assertFalse(self.scan('\n'.join(rows).replace('2 times','1 times')))
    def test_split_daemon(self):
        self.assertEqual(len(self.scan(logs().replace('sshd[','sshd-auth[',3))),1)
    def test_quoted_line(self):
        other='2026-01-01T01:00:00+00:00 box app[1]: x box sshd[9]: Failed password for alice from 192.0.2.8 port 1 ssh2'
        self.assertEqual(len(native.ssh(other+'\n'+logs())[0]),4)
    def test_forged_journal(self):
        row=dict(SYSLOG_IDENTIFIER='sshd',_COMM='logger',_HOSTNAME='box',__REALTIME_TIMESTAMP='1700000000000000',MESSAGE=logs(0).split(']: ')[1])
        with self.assertRaises(ValueError):
            native.ssh(json.dumps(row))
        row.update(_COMM='sshd-session',MESSAGE=list(row['MESSAGE'].encode()))
        self.assertEqual(len(native.ssh(json.dumps(row))[0]),1)
    def test_mixed_text(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'auth.log'
            extra=logs(0).replace('alice','<Event >')+'\n2026-01-01T01:00:00+00:00 box cron[1]: '
            p.write_bytes((extra).encode()+b'\xff\xfe\n'+logs().encode())
            self.assertEqual(rootline.analyze(rootline.read(p)[0])[0]['rule'],'RL04')
    @unittest.skipIf(sys.platform=='win32','POSIX permissions')
    def test_private_report(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'r.html'
            rootline.save(p,'x')
            self.assertEqual(p.stat().st_mode&0o777,0o600)
            with self.assertRaises(FileExistsError):
                rootline.save(p,'y')
    @unittest.skipIf(sys.platform=='win32','POSIX launcher')
    def test_launcher_link(self):
        with tempfile.TemporaryDirectory() as d:
            link=Path(d)/'rootline'
            link.symlink_to(Path('rootline').resolve())
            r=subprocess.run(['sh',str(link),'--version'],capture_output=True,text=True)
            self.assertIn(rootline.VERSION,r.stdout)
    def test_missing_zone(self):
        with self.assertRaises(ValueError):
            self.scan(logs().replace('2026-01-01T','Dec 10 '))
    def test_journal(self):
        s='\n'.join(json.dumps(dict(SYSLOG_IDENTIFIER='sshd',_HOSTNAME='linux',__REALTIME_TIMESTAMP=str(1700000000000000+i*1000000),MESSAGE=line.split(']: ')[1])) for i,line in enumerate(logs().splitlines()))
        self.assertEqual(self.scan(s)[0]['evidence'],[1,2,3,4])
    def test_security(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'security.xml'
            p.write_text(''.join(sec(i) for i in range(1,5)))
            ev,r=rootline.read(p)
            self.assertEqual(rootline.analyze(ev)[0]['rule'],'RL04')
            self.assertEqual(len(rootline.trace(ev,4)['activity']),4)
    def test_pair_ambiguity(self):
        rows={i:dict(id=k,event=i,host='lab',time='2026-01-01T01:00:00Z',fields=dict(image='one',processid='12')) for i,k in enumerate([1,4688,1],1)}
        self.assertEqual(native.pairs(rows),{})
        del rows[3]
        self.assertEqual(native.pairs(rows),{1:2,2:1})
    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux only')
    def test_live_child(self):
        with subprocess.Popen([sys.executable,'-c','import time;time.sleep(15)']) as child:
            try:
                ev,r=native.snapshot(child.pid)
                self.assertEqual(ev[2]['record'],str(os.getpid()))
                self.assertEqual(ev[1]['parent'],ev[2]['guid'])
                self.assertEqual(rootline.trace(ev,1)['lineage'][-1]['record'],str(child.pid))
            finally:
                child.terminate()
    def test_html(self):
        ev,_=native.ssh(logs())
        r=dict(source='</script><img>',sha256='x',ignored=0,findings=rootline.analyze(ev))
        h=rootline.report_html(r,ev,False)
        self.assertNotIn('</script><img>',h)
        js=h.split('<script>')[1].split('</script>')[0]
        self.assertIn(base64.b64encode(hashlib.sha256(js.encode()).digest()).decode(),h)
        self.assertEqual(len(json.loads(h.split('id="data">')[1].split('</script>')[0])['rows']),4)
    def test_console(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'case report.html'
            p=subprocess.run([sys.executable,'rootline.py','--console'],text=True,input=f'demo\nleads\nuse 1\ntree\nactivity\nreport {path}\nexit\n',capture_output=True,check=True)
            self.assertTrue(path.exists())
            self.assertIn('RL01',p.stdout)
