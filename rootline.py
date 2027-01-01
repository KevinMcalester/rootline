# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Rootline • endpoint evidence review."""
from investigate import analyze, report_html, save
import compare, evidence, hunts, native, query
import argparse, json, re, sys
from pathlib import Path
import xml.etree.ElementTree as ET

LOGO = r"""
    o---o
   /     \   ROOTLINE    0.7
  o---o---o  Process investigation
       \
        o"""
VERSION = '0.7'
def read(path,year=None,offset=None):
    return evidence.load(path,year,offset)

def trace(events,index):
    seed = events[index]
    host = seed['host']
    if seed['kind'].startswith('Login ') or not seed['guid']:
        ids={index}
        for hit in native.bursts(events) if seed['kind'].startswith('Login ') else ():
            if index in hit['evidence']:
                ids.update(hit['evidence'])
        return dict(focus=index,lineage=[],boundary='This record does not name a process',
                    excluded=[],activity=sorted([events[i] for i in ids],key=lambda e:e['time']))
    starts, exits, children = {}, {}, {}
    for e in events.values():
        if e['host'] != host:
            continue
        if e['kind'] in ('Start','Process audit'):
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
            'targetfilename','targetobject','newname','repeats','targetimage','servicename','taskname','targetusername','sharename','pipename','imageloaded','method','url','status','oldtime','newtime','deviceid','rulename','destinationhost','note']
    if commands:
        keys+=['commandline','imagepath','details']
    return '  '.join([f"#{e['event']}  {e['time']}  {e['host']}  {e['kind']}"]+
                     [k+'='+f[k] for k in keys if f.get(k)])

def notices(report):
    """What could not be read or looks altered, in plain words."""
    out=list(report.get('compared',()))
    for s in report.get('sources',()):
        if s.get('problem'):
            out.append(f"{s['name']}: not used. {s['problem']}")
        if s.get('damaged'):
            out.append(f"{s['name']}: {s['damaged']} damaged records skipped")
        if s.get('chunks_changed'):
            out.append(f"{s['name']}: {s['chunks_changed']} blocks do not match their own checksum. The log was open when copied, damaged or changed")
        if s.get('gaps'):
            missing=sum(max(0,b-a-1) for a,b in s['gaps'])
            out.append(f"{s['name']}: record numbers jump {len(s['gaps'])} times ({missing} numbers missing). Records may have been removed")
    return out

def overview(report,commands,events,limit=12,hint='Follow one with --event NUMBER, or write a report with --html NEWFILE.'):
    lines=[]
    hits=report['findings']
    for s in report.get('sources',()):
        if s['supported'] or len(report['sources'])<10:
            lines.append(f"{s['name']}  {s['supported']} used / {s['ignored']} skipped  SHA256 {s['sha256']}")
    lines+=['NOTE  '+n for n in notices(report)]
    stories={}
    for h in hits:
        stories.setdefault(h['story'],[]).append(h)
    if report.get('fresh'):
        lines+=['','NEW since the known good logs']
        for what,rows in report['fresh'].items():
            lines.append(f"  {what} ({len(rows)})")
            lines+=[f"    #{r['event']}  {r['what'][:150]}"+(f"  x{r['count']}" if r['count']>1 else '') for r in rows[:6]]
            if len(rows)>6:
                lines.append(f'    and {len(rows)-6} more. See them with --search "new=*"')
    if not hits:
        return lines+['','No check matched. That does not show the machine is clean. List the records with --events.']
    count={k:sum(h['level']==k for h in hits) for k in ('high','medium','low')}
    lines+=['',f"{len(stories)} {'story' if len(stories)==1 else 'stories'} from {len(hits)} {'lead' if len(hits)==1 else 'leads'} ({count['high']} high, {count['medium']} medium, {count['low']} low). Strongest first."]
    for n,rows in list(stories.items())[:limit]:
        first=events[rows[0]['evidence'][0]]
        lines+=['',f"STORY {n}  {' > '.join(rows[0].get('hosts',[first['host']])[:4])}  {rows[0]['first'][:19]} to {rows[0]['last'][:19]} UTC"]
        for h in rows[:8]:
            e=events[h['evidence'][0]]
            more=f" and {len(h['evidence'])-1} more" if len(h['evidence'])>1 else ''
            lines.append(f"  {h['level'].upper():6} {h['rule']:6} {h['title']}  [{h['technique']}]  #{e['event']}{more}")
            if commands and e['fields'].get('commandline'):
                lines.append('         '+e['fields']['commandline'][:300])
        if len(rows)>8:
            lines.append(f'  and {len(rows)-8} more leads')
    if len(stories)>limit:
        lines+=['',f'{len(stories)-limit} weaker stories not shown. Use --html for all of them.']
    return lines+['',hint]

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

def checks():
    """Every built-in check as (number, level, technique, title, why)."""
    import rules
    from investigate import OLD
    old={'RL01':('Outbound connection followed by a file write','The same process connected out and wrote a file within a minute.'),
         'RL02':('Startup registry value changed','A Run or RunOnce value was set. Low when it points into Program Files.'),
         'RL03':('Certificate bundle referenced','certutil named a PFX or P12 file.'),
         'RL04':('Login accepted after repeated failures','Three or more failures, then a success, within five minutes.')}
    rows=[(k,OLD[k]['level'],OLD[k]['technique'],*v) for k,v in old.items()]
    rows+=[('RL131','medium','T1059','Several small oddities in one process tree','Five or more different small things came together. Each is ordinary alone.'),
           ('RL132','high','T1021','Activity moved from one machine to another','A login from another machine in the case, and something was started within two minutes.')]
    rows+=[(r['id'],r['level'],r['technique'],r['title'],r['why']) for r in rules.RULES]
    import rules_more
    rows+=[(s['id'],s['level'],s['technique'],s['title'],s['why']) for s in rules_more.SEQUENCES]
    rows+=[('RL70','high','-','Entry from your indicator list seen','Only with --indicators. An address, name or hash from your own list appears in a record.'),
           ('RL29','high','T1110.003','One source tried many accounts','Six or more accounts failed from one address within ten minutes.'),
           ('RL30','medium','T1110.001','Many failed logins from one source','Ten or more failures from one address within ten minutes.'),
           ('RL34','medium','T1082','Several look-around commands in a row','Four or more different commands about the system from one parent within five minutes.')]
    return sorted(rows)

def sigma_rules(path,level):
    if not path:
        return ()
    import sigma
    rules,skipped=sigma.load(path,level)
    print(f'{len(rules)} Sigma rules ready, {sum(skipped.values())} skipped as not supported',file=sys.stderr)
    return rules

def zone(text):
    from datetime import timedelta, timezone
    m=re.fullmatch(r'([+-])(\d\d):?(\d\d)',text or '+0000')
    if not m or int(m[2])>14 or int(m[3])>59:
        raise ValueError('Write the zone as +0100 or -0600')
    return timezone((1 if m[1]=='+' else -1)*timedelta(hours=int(m[2]),minutes=int(m[3])))

def period(report,rows,a):
    """Limit leads and searched records to --from and --to. Parents from before stay available to trace."""
    begin=query.moment(a.since).astimezone(evidence.timezone.utc).isoformat() if a.since else ''
    end=query.moment(a.until).astimezone(evidence.timezone.utc).isoformat() if a.until else '~'
    if begin>=end:
        raise ValueError('--from must be earlier than --to')
    report['findings']=[h for h in report['findings'] if h['last']>=begin and h['first']<end]
    return [e for e in rows if begin<=e['time']<end]

def answer(a,events,report,rows):
    """Run --search or --hunt and return the text to print."""
    case=query.Case(events,report['findings'],zone(a.zone),report.get('new'))
    show=lambda e:describe(e,a.commands)
    if a.hunt and a.hunt.lower()=='all':
        if a.csv or a.json:
            raise ValueError('Choose one hunt for --csv or --json')
        out=[]
        for name,h in hunts.HUNTS.items():
            result=hunts.run(case,name,rows)
            if result.rows:
                out+=['',f"{name.upper()}  {h['title']} ({len(result.rows)})",h['look']]+['  '+s for s in query.lines(result,None,case,show,5)[:6]]
        return '\n'.join(out+['','Hunts that found nothing are not shown. Use --hunt NAME for a full list.'])
    result,shown=(hunts.run(case,a.hunt,rows),None) if a.hunt else query.run(case,a.search,rows)
    names,cells=query.table(result,shown,case,a.commands)
    if a.csv:
        save(a.csv,query.to_csv(names,cells))
        return f'{len(cells)} rows written to {ascii(str(a.csv))}'
    if a.json:
        return json.dumps([dict(zip(names,r)) for r in cells],indent=2)
    head=[hunts.HUNTS[a.hunt.lower()]['title'],hunts.HUNTS[a.hunt.lower()]['look'],''] if a.hunt else []
    return '\n'.join(head+query.lines(result,shown,case,show))

def main():
    if hasattr(sys.stdout,'reconfigure'):
        sys.stdout.reconfigure(errors='backslashreplace')
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('capture',nargs='*',help='one or more files, or a folder')
    p.add_argument('--version',action='version',version='rootline '+VERSION)
    p.add_argument('--search',metavar='QUERY',help='find, count and rank records, e.g. "kind=Connection | rare name,dst"')
    p.add_argument('--hunt',metavar='NAME',help='run a ready-made search, or all of them with: all')
    p.add_argument('--hunts',action='store_true',help='list the ready-made searches')
    p.add_argument('--indicators',metavar='FILE',help='report records that contain an address, name or hash from your list')
    p.add_argument('--known',metavar='PATH',nargs='+',help='logs known to be good: shows what is new and leaves out what is the same')
    p.add_argument('--from',dest='since',metavar='TIME',help='only leads and search results from this time on (UTC)')
    p.add_argument('--to',dest='until',metavar='TIME',help='only leads and search results before this time (UTC)')
    p.add_argument('--zone',help='your timezone for hour and day in searches, e.g. --zone=-0600')
    p.add_argument('--csv',type=Path,metavar='NEWFILE',help='write search or hunt results for a spreadsheet')
    p.add_argument('--console',action='store_true',help='open the investigation console')
    p.add_argument('--manual',action='store_true',help='print full user manual')
    p.add_argument('--checks',action='store_true',help='list the built-in checks')
    p.add_argument('--live',type=int,metavar='PID',help='Linux snapshot of current ancestry')
    p.add_argument('--year',type=int,help='Single year for classic SSH syslog')
    p.add_argument('--offset',help='Timezone offset for classic SSH syslog, e.g. --offset=-0600')
    p.add_argument('--auto',action='store_true',help='trace the strongest lead')
    p.add_argument('--events',action='store_true',help='list every supported record')
    p.add_argument('--sigma',metavar='PATH',help='also run Sigma rules from a file or folder')
    p.add_argument('--level',choices=('low','medium','high'),default='low',help='hide leads below this level')
    p.add_argument('--event',type=int,help='1-based source ordinal, including ignored events')
    p.add_argument('--commands',action='store_true',help='show potentially sensitive command lines')
    p.add_argument('--html',type=Path,help='create a new offline report')
    p.add_argument('--json',action='store_true',help='print full evidence including sensitive raw fields')
    a = p.parse_args()
    print(LOGO,file=sys.stderr)
    if a.manual:
        print(Path(__file__).with_name('MANUAL.md').read_text(encoding='utf8'))
        return
    if a.checks:
        for r in checks():
            print(f'{r[0]}  {r[1]:6}  {r[2]:9}  {r[3]}')
        return
    if a.hunts:
        for name,h in hunts.HUNTS.items():
            print(f"{name:16} {h['title']}")
        return
    asking=a.search is not None or a.hunt is not None
    if asking and (a.console or a.html or a.auto or a.event is not None or a.events or a.live is not None or a.search is not None and a.hunt is not None):
        p.error('Use --search or --hunt with captures only, one at a time')
    if a.csv and not asking:
        p.error('--csv needs --search or --hunt')
    if a.known and (a.console or a.live is not None):
        p.error('Use --known with captures only')
    if a.console and (a.html or a.json or a.live is not None or a.event is not None or a.auto or a.commands):
        p.error("Console accepts only a capture and date options")
    if a.console or (len(sys.argv)==1 and sys.stdin.isatty()):
        from console import Console
        try:
            session=Console(sys.modules[__name__],a.year,a.offset,sigma_rules(a.sigma,a.level))
            session.zone=zone(a.zone)
            session.indicators=hunts.Indicators(a.indicators) if a.indicators else None
            if a.capture:
                session.load(*read(a.capture,a.year,a.offset))
        except (ValueError,OSError,ET.ParseError,OverflowError,TypeError) as err:
            p.error(ascii(str(err)))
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
        extra=sigma_rules(a.sigma,a.level)
        known=None
        if a.known:
            good,_=read(a.known,a.year,a.offset)
            known=compare.Known(good,analyze(good,extra))
            del good
        order=('low','medium','high')
        report.update(findings=[h for h in analyze(events,extra,hunts.Indicators(a.indicators) if a.indicators else None) if order.index(h['level'])>=order.index(a.level)])
        rows=period(report,list(events.values()),a)
        if known:
            report['findings'],more=compare.review(known,events,report['findings'])
            report.update(more)
            report['new']=compare.new_records(known,events)
        if asking:
            print(answer(a,events,report,rows))
            return
        report.pop('new',None)
        if a.auto and a.event is not None:
            p.error('Choose --auto or --event')
        if a.auto and report['findings']:
            hit=report['findings'][0]
            a.event=hit['evidence'][-1 if hit['rule']=='RL04' else 0]
        if a.event is None:
            if a.events:
                report.update(inventory=rows)
        elif a.event in events:
            report.update(trace(events,a.event))
        else:
            p.error('Choose a supported event from the inventory')
        lines = [re.sub(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]', '?',s) for s in (overview(report,a.commands,events) if a.event is None and not a.events else render(report,a.commands))]
        if a.html:
            report['notes']=notices(report)
            content=report_html(report,events,a.commands)
            save(a.html,content)
        if a.html and not a.json and len(lines)>60:
            lines=lines[:60]+['Terminal preview limited to 60 lines. Full report: '+ascii(str(a.html))]
        print(json.dumps(report,indent=2) if a.json else '\n'.join(lines))
    except (ValueError,OSError,ET.ParseError,OverflowError,TypeError) as err:
        p.error(ascii(str(err)))
if __name__=='__main__':
    main()
