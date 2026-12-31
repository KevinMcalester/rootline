"""Measure each run in a fresh Linux process. No network or permanent fixtures."""
import sys, time, tempfile, resource, json
from pathlib import Path
from rootline import read, analyze, trace
from test_rootline import event
count=int(sys.argv[1])
with tempfile.TemporaryDirectory() as d:
    p=Path(d)/'bench.log'
    with p.open('w') as out:
        for i in range(count//5):
            for j in range(5):
                out.write('Dec 10 10:00:0%d lab sshd[7]: %s password for user%d from 192.0.2.20 port 22 ssh2\n'%(j,'Accepted' if j==4 else 'Failed',i))
    start=time.perf_counter()
    ev,r=read(p,2025,'+0000')
    parse=time.perf_counter()
    hits=analyze(ev)
    end=time.perf_counter()
    assert len(hits)==count//5 and len(ev)==count
    print(json.dumps(dict(source='SSH',events=len(ev),hits=len(hits),parse_s=parse-start,rules_s=end-parse,peak_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)),flush=True)
    from investigate import report_html
    if '--report' in sys.argv:
        r.update(findings=hits,source=p.name)
        t=time.perf_counter()
        html=report_html(r,ev,False)
        print(json.dumps(dict(report_bytes=len(html.encode()),render_s=time.perf_counter()-t,peak_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)))
