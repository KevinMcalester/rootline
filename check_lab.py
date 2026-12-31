"""Run bundled synthetic tests on named Linux SSH hosts, without installation."""
from pathlib import Path
import argparse
import re
import subprocess
import sys

def payload():
    folder = Path(__file__).resolve().parent
    sources = {name:(folder/name).read_text(encoding='utf8')
               for name in ('rootline.py','investigate.py','native.py','console.py','evtx.py','evidence.py','audit.py','rules.py','sigma.py',
                            'test_rootline.py','test_native.py','test_evidence.py','windows.xml','rootline','ui/style.css','ui/app.js','ui/layout.html')}
    return ('import tempfile, subprocess, sys, pathlib\n'
            'print(sys.version,flush=True)\n'
            'if sys.version_info < (3,11): sys.exit("Python 3.11+ required")\n'
            'with tempfile.TemporaryDirectory() as folder:\n'
            '    (pathlib.Path(folder)/"ui").mkdir()\n'
            f'    for name,code in {ascii(sources)}.items():\n'
            '        (pathlib.Path(folder)/name).write_text(code,encoding="utf8")\n'
            '    sys.exit(subprocess.call([sys.executable,"-m","unittest","-v"],cwd=folder))\n').encode()

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('hosts',nargs='+')
    args=parser.parse_args()
    failed=False
    for host in args.hosts:
        if not re.fullmatch(r'(?:[\w.]+@)?[a-zA-Z0-9][\w.-]*',host):
            parser.error('Use host or user@host')
        print('Testing',host,flush=True)
        try:
            result=subprocess.run(['ssh','-T','-oBatchMode=yes','-oStrictHostKeyChecking=yes',
                                   '-oConnectTimeout=8',host,'python3 -'],input=payload(),timeout=90)
            failed |= result.returncode!=0
        except (OSError,subprocess.TimeoutExpired) as err:
            print(err,file=sys.stderr)
            failed=True
    sys.exit(int(failed))
