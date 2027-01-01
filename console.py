# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only investigation console. Deliberately has no shell escape."""
import cmd, json, re
from pathlib import Path
from investigate import analyze, report_html, save
import hunts, native, query

def filename(s):
    return Path(s.strip().strip('"').strip("'")).expanduser()

class Console(cmd.Cmd):
    intro='Type help for commands. Try demo, stories, use 1, tree, then report case.html.'
    prompt='rootline > '
    def __init__(self,core,year=None,offset=None,extra=()):
        super().__init__()
        self.core=core
        self.year,self.offset=year,offset
        self.extra=extra
        self.zone=self.indicators=self.result=None
        self.events={}
        self.case={}
        self.focus=None
        self.matches=[]
        self.cursor=0
    def emptyline(self):
        pass
    def onecmd(self,line):
        try:
            if line.lstrip().startswith('!'):
                print('Shell commands are unavailable.')
                return
            return super().onecmd(line)
        except (ValueError,KeyError,IndexError,OSError,OverflowError,TypeError,
                self.core.ET.ParseError) as exc:
            print('Could not complete command.',ascii(str(exc)))
    def need(self):
        if not self.events:
            raise ValueError('Use open PATH, demo or live PID first')
    def show(self,e):
        print(re.sub(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]','?',self.core.describe(e,False)))
    def load(self,events,case):
        case.update(findings=analyze(events,self.extra,self.indicators))
        self.events,self.case=events,case
        self.focus=None
        self.matches=[]
        self.result=None
        self.prompt='rootline [case] > '
        self.do_status('')
    def do_demo(self,arg):
        """demo — load a fictional endpoint investigation."""
        self.do_open(str(Path(__file__).with_name('windows.xml')))
    def do_open(self,arg):
        """open PATH — load a file or a folder: EVTX, XML, audit.log, SSH log or journal JSON. Spaces are allowed."""
        path=filename(arg)
        ev,case=self.core.read(path,self.year,self.offset)
        self.load(ev,case)
    def do_live(self,arg):
        """live PID — take a Linux process ancestry snapshot."""
        self.load(*native.snapshot(int(arg)))
        self.do_focus('1')
    def do_status(self,arg):
        """status — show current evidence, fingerprint, selection and coverage."""
        self.need()
        print(ascii(self.case['source']),self.case['sha256'])
        print(len(self.events),'records |',self.case['ignored'],'skipped |',len(self.case['findings']),'leads | focus',self.focus or 'none')
        for n in self.core.notices(self.case):
            print('NOTE',ascii(n))
    def do_leads(self,arg):
        """leads [page] — list ten leads per page. Use the number on the left with use."""
        self.need()
        first=max(0,int(arg or 1)-1)*10
        hits=self.case['findings']
        for i,h in enumerate(hits[first:first+10],first+1):
            print(f"{i:3} story {h['story']:<3} {h['level']:6} {h['rule']} {h['title']}",h['evidence'][:8])
        if first>=len(hits):
            print('No leads on this page. Try events or search.')
    def do_stories(self,arg):
        """stories — show leads grouped by what belongs together, strongest first."""
        self.need()
        for line in self.core.overview(self.case,False,self.events,8,'Follow a record with focus NUMBER, or see leads.'):
            print(re.sub(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]','?',line))
    def do_use(self,arg):
        """use NUMBER — explain a lead and select its principal evidence."""
        self.need()
        n=int(arg)
        if not 1<=n<=len(self.case['findings']):
            raise ValueError('Choose a lead number from leads')
        hit=self.case['findings'][n-1]
        print(hit['title'],ascii(hit['reason']),ascii(hit['check']),sep='\n')
        self.do_focus(str(hit['evidence'][-1 if hit['rule']=='RL04' else 0]))
    def do_focus(self,arg):
        """focus NUMBER — select a source event. Use tree and activity next."""
        self.need()
        n=int(arg.lstrip('#'))
        if n not in self.events:
            raise ValueError('Unknown event. Try events.')
        self.focus=n
        self.prompt=f'rootline [#{n}] > '
        self.show(self.events[n])
    def do_search(self,arg):
        """search QUERY — words, FIELD=VALUE, FIELD:PART, and, or, not, then | steps. See help query."""
        self.need()
        case=self.question()
        self.answer(case,*query.run(case,arg or '*'))
    def question(self):
        return query.Case(self.events,self.case['findings'],self.zone)
    def answer(self,case,result,shown=None):
        self.result=query.table(result,shown,case)
        if isinstance(result,query.Table) or shown:
            print('\n'.join(query.lines(result,shown,case,lambda e:self.core.describe(e,False),25)))
            return
        self.matches=result
        self.cursor=0
        print(len(result),'records')
        self.do_more('')
    def help_query(self):
        print('search powershell                          any field contains it\n'
              'search name=cmd.exe account:svc            both must match\n'
              'search port>1024 or ip=10.0.0.0/8          numbers, networks, public, private\n'
              'search cmd~"enc\\w* " not host=pc7          a pattern, and leaving something out\n'
              'search after:2026-10-01T08:00 level=high   time in UTC, and records behind leads\n'
              'search kind=Connection | rare name,dst     group and count\n\nFields made by Rootline:')
        print('\n'.join(f'  {k:11} {v}' for k,v in query.OWN.items()))
        print('  '+', '.join(query.ALIAS)+', and every field name in the log.\n\nSteps after |:')
        print('\n'.join(f'  {k} {v}' for k,v in query.STEPS.items()))
    def do_hunt(self,arg):
        """hunt [NAME] — list the ready-made searches, or run one."""
        if not arg:
            for name,h in hunts.HUNTS.items():
                print(f"{name:16} {h['title']}")
            return
        self.need()
        case=self.question()
        result=hunts.run(case,arg.strip())
        print(hunts.HUNTS[arg.strip().lower()]['look'])
        self.answer(case,result)
    def do_around(self,arg):
        """around [5m] — everything on the same machine close to the selected record."""
        if not self.focus:
            raise ValueError('Select a record with focus first')
        case=self.question()
        self.answer(case,query.nearby(case,[self.events[self.focus]],query.span(arg or '5m')))
    def do_indicators(self,arg):
        """indicators PATH — check the case against your list of addresses, names and hashes."""
        found=hunts.Indicators(filename(arg))
        print(len(found),'entries,',found.skipped,'lines skipped')
        self.indicators=found
        if self.events:
            self.load(self.events,self.case)
    def do_csv(self,arg):
        """csv PATH — save the latest search or hunt for a spreadsheet."""
        if not self.result:
            raise ValueError('Use search or hunt first')
        save(filename(arg),query.to_csv(*self.result))
        print(len(self.result[1]),'rows saved.')
    def do_events(self,arg):
        """events — list source records in input order."""
        self.do_search('')
    def do_more(self,arg):
        """more — show the next 15 rows of the latest list."""
        for e in self.matches[self.cursor:self.cursor+15]:
            self.show(e)
        self.cursor+=15
        if self.cursor<len(self.matches):
            print('Type more to continue.')
    def selection(self):
        if not self.focus:
            raise ValueError('Select a lead with use or an event with focus')
        return self.core.trace(self.events,self.focus)
    def do_tree(self,arg):
        """tree — show ancestry and the evidence boundary."""
        r=self.selection()
        for e in r['lineage']:
            self.show(e)
        print('Stopped:',r['boundary'],'| excluded',r['excluded'])
    def do_activity(self,arg):
        """activity — timeline for selected process, descendants or login sequence."""
        self.matches=self.selection()['activity']
        self.cursor=0
        self.do_more('')
    def do_report(self,arg):
        """report PATH — create a new interactive HTML file without command lines."""
        self.need()
        case=self.case.copy()
        if self.focus:
            case.update(self.selection())
        case['notes']=self.core.notices(case)
        html=report_html(case,self.events,False)
        save(filename(arg),html)
        print('Report saved.')
    def do_clear(self,arg):
        """clear — release loaded evidence. Does not remove any files."""
        self.events={}; self.case={}; self.matches=[]; self.focus=None
        self.prompt='rootline > '
    def do_exit(self,arg):
        """exit — leave Rootline."""
        return True
    do_quit=do_exit
    do_EOF=do_exit
