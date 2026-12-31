"""Rootline • endpoint evidence review."""
from investigate import analyze, report_html, save
import native, subprocess
import argparse, hashlib, html, json, re, sys, uuid
from datetime import datetime, timezone
from pathlib import Path
import xml.etree.ElementTree as ET

LOGO = r"""
    o---o
   /     \   ROOTLINE    0.4
  o---o---o  Process investigation
       \
        o"""
VERSION = '0.4'
KINDS = {1:'Start',3:'Connection',5:'Exit',11:'File created/overwritten',
         12:'Registry object',13:'Registry value',14:'Registry rename',
         22:'DNS query',23:'File deletion',26:'File deletion'}
def guid(value):
    try:
        g = uuid.UUID(value.strip())
        if g.int:
            return str(g)
    except ValueError:
        pass
    return ''

def read(path,year=None,offset=None):
    raw = Path(path).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if str(path).lower().endswith('.evtx'):
        raw=native.evtx(path)
        if hashlib.sha256(Path(path).read_bytes()).hexdigest()!=digest:
            raise ValueError('EVTX changed during export')
    encoding = 'utf-16' if raw.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig'
    # Undecodable bytes are kept visible as \\xNN. Text logs may carry them, event XML may not.
    data = raw.decode(encoding,'backslashreplace')
    # A login name can contain "<Event ", so sshd lines never decide the format.
    if data.lstrip().startswith('{') or not any(
            re.search(r'<Event(?=[\s>])',s) and not native.LINE.match(s) for s in data.splitlines()):
        events,ignored=native.ssh(data,year,offset)
        return events,dict(supported=len(events),ignored=ignored,sha256=digest)
    raw.decode(encoding)
    if re.search(r'<!DOCTYPE|<!ENTITY|<!--|<!\[CDATA\[',data,re.I):
        raise ValueError('Unsupported XML declaration, comment or CDATA')
    events = {}
    ignored = 0
    for i,m in enumerate(re.finditer(r'<Event(?=[\s>])[^>]*>.*?</Event\s*>',data,re.S),1):
        el = ET.fromstring(m[0])
        for node in el.iter():
            node.tag = node.tag.split('}')[-1]
        system = el.find('System')
        if system is None:
            raise ValueError(f'Missing System in event {i}')
        provider = system.find('Provider')
        security=provider is not None and provider.get("Name","").lower()=="microsoft-windows-security-auditing"
        if not security and (provider is None or provider.get('Name','').lower() not in ('linux-sysmon','microsoft-windows-sysmon','sysmon','microsoft-linux-sysmon')):
            ignored += 1
            continue
        kind = int(system.findtext('EventID','0'))
        if kind not in ((4624,4625,4688) if security else KINDS):
            ignored += 1
            continue
        fields = {}
        for d in el.findall('EventData/Data'):
            key = d.get('Name','').lower()
            if key in fields:
                raise ValueError(f'Duplicate field in event {i}')
            fields[key] = d.text or ''
        host = system.findtext('Computer','').strip().lower()
        proc = guid(fields.get('processguid',''))
        if (not security and not proc) or not host:
            ignored += 1
            continue
        t = fields.get('utctime') or next((n.get('SystemTime','') for n in system.findall('TimeCreated')), '')
        stamp = datetime.fromisoformat(t.replace('Z','+00:00'))
        stamp = stamp.replace(tzinfo=stamp.tzinfo or timezone.utc).astimezone(timezone.utc)
        if security:
            events[i]=native.windows(i,kind,host,stamp.isoformat(),system.findtext('EventRecordID',''),fields)
            continue
        events[i] = dict(event=i,id=kind,record=system.findtext('EventRecordID',''),host=host,
                         time=stamp.isoformat(),kind=KINDS[kind],guid=proc,
                         parent=guid(fields.get('parentprocessguid','')),fields=fields)
    if len(events)+ignored != len(re.findall(r'<Event(?=[\s>])',data)):
        raise ValueError('Incomplete XML event. Check for truncated logs.')
    if not events:
        raise ValueError('No supported Security or Sysmon events. Check the provider, host and process identifiers')
    return events,dict(sha256=digest,ignored=ignored,supported=len(events))

def trace(events,index):
    seed = events[index]
    host = seed['host']
    if seed['kind'].startswith('Login ') or seed['kind']=='Process audit':
        ids={index}
        for hit in native.bursts(events):
            if index in hit['evidence']:
                ids.update(hit['evidence'])
        return dict(focus=index,lineage=[],boundary='No process GUID linkage for this evidence type',
                    excluded=[],activity=sorted([events[i] for i in ids],key=lambda e:e['time']))
    starts, exits, children = {}, {}, {}
    for e in events.values():
        if e['host'] != host:
            continue
        if e['kind']=='Start':
            starts.setdefault(e['guid'],[]).append(e)
            children.setdefault(e['parent'],[]).append(e)
        if e['kind']=='Exit':
            exits.setdefault(e['guid'],[]).append(e['time'])
    def issue(g,t):
        if not g or g not in starts:
            return 'Missing process creation'
        if len(starts[g])!=1:
            return 'Conflicting or repeated creation records'
        if starts[g][0]['time']>t:
            return 'Creation occurs after linked event'
        if any(x<t for x in exits.get(g,())):
            return 'Exit precedes linked event'
        return ''
    chain, seen = [], set()
    g,t = seed['guid'],seed['time']
    while True:
        stop = issue(g,t)
        if stop:
            break
        if g in seen:
            stop = 'Cycle in parent records'
            break
        seen.add(g)
        e = starts[g][0]
        chain.append(e)
        g,t = e['parent'],e['time']
        if not g:
            stop = 'Parent GUID absent, invalid or zero'
            break
    branch = {seed['guid']}
    pending = [seed['guid']] if chain else []
    rejected = set()
    while pending:
        g = pending.pop()
        for child in children.get(g,()):
            c = child['guid']
            if c in seen or issue(g,child['time']) or issue(c,child['time']):
                rejected.add(child['event'])
                continue
            seen.add(c)
            branch.add(c)
            pending.append(c)
    related = []
    for e in events.values():
        if e['host']==host and e['guid'] in branch:
            if e!=seed and (not chain or issue(e['guid'],e['time'])):
                rejected.add(e['event'])
            else:
                related.append(e)
    return dict(focus=index,lineage=chain[::-1],boundary=stop,
                excluded=sorted(rejected-{index}),
                activity=sorted(related,key=lambda e:(e['time'],e['event'])))

def describe(e,commands):
    f = e['fields']
    keys = ['image','user','sourceip','destinationip','destinationport','initiated','queryname',
            'targetfilename','targetobject','newname','repeats']
    if commands:
        keys.append('commandline')
    return '  '.join([f"#{e['event']}  {e['time']}  {e['host']}  {e['kind']}"]+
                     [k+'='+f[k] for k in keys if f.get(k)])

def render(report,commands):
    lines = [f"SHA256 {report['sha256']}",f"{report['supported']} supported / {report['ignored']} ignored"]
    lines += [h['rule']+' '+h['title']+' '+str(h['evidence']) for h in report['findings']]
    if 'inventory' in report:
        return lines+['Choose a source event with --event NUMBER']+[describe(e,commands) for e in report['inventory']]
    lines += [f"FOCUS #{report['focus']}   /   Recorded ancestry, oldest first" if report['lineage'] else f"FOCUS #{report['focus']}"]
    lines += [describe(e,commands) for e in report['lineage']]
    lines += ['Trace stopped: '+report['boundary'],'Initial access remains unproven.',
              'RELATED RECORDS   /   UTC']
    lines += [describe(e,commands) for e in report['activity']]
    if report.get('source','').startswith('Live Linux'):
        lines.insert(0,'LIVE SNAPSHOT / approximate process starts and current parents only')
    if report['excluded']:
        lines.append('Excluded links to review: '+str(report['excluded']))
    return lines

def main():
    if hasattr(sys.stdout,'reconfigure'):
        sys.stdout.reconfigure(errors='backslashreplace')
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('capture',nargs='?')
    p.add_argument('--version',action='version',version='rootline '+VERSION)
    p.add_argument('--console',action='store_true',help='open the investigation console')
    p.add_argument('--manual',action='store_true',help='print full user manual')
    p.add_argument('--live',type=int,metavar='PID',help='Linux snapshot of current ancestry')
    p.add_argument('--year',type=int,help='Single year for classic SSH syslog')
    p.add_argument('--offset',help='Timezone offset for classic SSH syslog, e.g. --offset=-0600')
    p.add_argument('--auto',action='store_true',help='trace the first rule match, otherwise list events')
    p.add_argument('--event',type=int,help='1-based source ordinal, including ignored events')
    p.add_argument('--commands',action='store_true',help='show potentially sensitive command lines')
    p.add_argument('--html',type=Path,help='create a new offline report')
    p.add_argument('--json',action='store_true',help='print full evidence including sensitive raw fields')
    a = p.parse_args()
    print(LOGO,file=sys.stderr)
    if a.manual:
        print(Path(__file__).with_name('MANUAL.md').read_text(encoding='utf8'))
        return
    if a.console and (a.html or a.json or a.live is not None or a.event is not None or a.auto or a.commands):
        p.error("Console accepts only a capture and date options")
    if a.console or (len(sys.argv)==1 and sys.stdin.isatty()):
        from console import Console
        session=Console(sys.modules[__name__],a.year,a.offset)
        if a.capture:
            session.onecmd("open "+a.capture)
        try:
            session.cmdloop()
        except KeyboardInterrupt:
            print()
        return
    try:
        if a.live is not None:
            if a.capture or a.event is not None or a.auto:
                p.error('Use --live PID without a capture or selection')
            events,report=native.snapshot(a.live)
            a.event=1
        else:
            if not a.capture:
                p.error('Provide a capture or --live PID')
            events,report = read(a.capture,a.year,a.offset)
            report.update(source=Path(a.capture).name)
        report.update(findings=analyze(events))
        if a.auto and a.event is not None:
            p.error('Choose --auto or --event')
        if a.auto and report['findings']:
            hit=report['findings'][0]
            a.event=hit['evidence'][-1 if hit['rule']=='RL04' else 0]
        if a.event is None:
            report.update(inventory=list(events.values()))
        elif a.event in events:
            report.update(trace(events,a.event))
        else:
            p.error('Choose a supported event from the inventory')
        lines = [re.sub(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]', '?',s) for s in render(report,a.commands)]
        if a.html:
            content=report_html(report,events,a.commands)
            save(a.html,content)
        if a.html and not a.json and len(lines)>35:
            lines=lines[:35]+['Terminal preview limited to 35 lines. Full report: '+ascii(str(a.html))]
        print(json.dumps(report,indent=2) if a.json else '\n'.join(lines))
    except (ValueError,OSError,ET.ParseError,subprocess.CalledProcessError,OverflowError,TypeError) as err:
        p.error(ascii(str(err)))
if __name__=='__main__':
    main()
