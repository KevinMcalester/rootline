"""Windows events saved as JSON by other tools: one object per line, or one list.

Four shapes are known: nested under Event or System (evtx_dump, Velociraptor), nested under
winlog or event_data (Winlogbeat), flat with one key per field (NXLog and similar), and the
tables of Azure Monitor, which keep the fields as JSON or XML text in one column.
"""
import json, re
import xml.etree.ElementTree as ET

LIMIT=32*1024*1024
CLASSIC=('powershell','msiinstaller','application error','esent')
COVER={'@timestamp','@version','timecreated','eventtime','eventreceivedtime','hostname','computer','channel','sourcename','providername','provider_name',
       'providerguid','eventid','recordnumber','keywords','level','severity','severityvalue','task','category','opcode','opcodevalue','sourcemoduletype',
       'sourcemodulename','eventsourcename','provider','timegenerated','eventdata','tenantid','sourcesystem','_resourceid','managementgroupname','mg','type','sourcecomputerid','eventoriginid','timecollected','activity','eventlevel','eventlevelname','executionprocessid','threadid','tags','host','port','message','eventtype','version','accounttype','userid'}

def text(value):
    if value is None:
        return ''
    if isinstance(value,bool):
        return str(value).lower()
    if isinstance(value,dict):
        return text(value.get('#text',value.get('Value','')))
    if isinstance(value,list):
        return '\n'.join(map(text,value))
    return str(value)

def part(obj,name):
    """Attributes of an element, in either style evtx_dump writes them."""
    inner=obj.get(name)
    inner=inner.get('#attributes',inner) if isinstance(inner,dict) else obj.get(name+'_attributes')
    return inner if isinstance(inner,dict) else {}

def entries(value):
    value=value.get('#text') if isinstance(value,dict) else value
    return value if isinstance(value,list) else [value]

def pairs(data,classic):
    """Named values of a record. Values without a name get an empty one."""
    out=[]
    for key,value in (data.items() if isinstance(data,dict) else ()):
        if key.startswith('#') or key.endswith('_attributes'):
            continue
        if key=='Data' or classic and re.fullmatch(r'param\d+',key):
            out+=[('',text(v)) for v in entries(value)]
        else:
            out.append((key,text(value)))
    return out

def once(rows):
    """Converters repeat some fields in another spelling. The first one that says something counts."""
    seen={}
    loose=[]
    for key,value in rows:
        low=key.lower()
        if not key:
            loose.append((key,value))
        elif not seen.get(low,('',''))[1]:
            seen[low]=(key,value)
    return list(seen.values())+loose

# Some collectors leave the provider out. These logs have only one that matters here.
ONLY={'security':'Microsoft-Windows-Security-Auditing','microsoft-windows-sysmon/operational':'Microsoft-Windows-Sysmon','windows powershell':'PowerShell',
      'microsoft-windows-powershell/operational':'Microsoft-Windows-PowerShell','microsoft-windows-windows defender/operational':'Microsoft-Windows-Windows Defender'}

def column(value):
    """Fields kept as text in one column."""
    if isinstance(value,dict):
        return pairs(value,False)
    if not isinstance(value,str) or len(value)>LIMIT:
        return []
    if value.lstrip()[:1]=='{':
        try:
            return pairs(json.loads(value),False)
        except (ValueError,RecursionError):
            return []
    if value.lstrip()[:1]!='<' or re.search(r'<!DOCTYPE|<!ENTITY',value,re.I):
        return []
    try:
        return [(d.get('Name') or '',d.text or '') for d in ET.fromstring(value).iter() if d.tag.split('}')[-1]=='Data']
    except ET.ParseError:
        return []

def record(obj):
    """Arguments for evidence.shape, or None when this is not a Windows event."""
    if not isinstance(obj,dict):
        return None
    event=obj.get('Event') if isinstance(obj.get('Event'),dict) else obj
    system=event.get('System')
    if isinstance(system,dict):
        provider=part(system,'Provider')
        name=text(provider.get('Name'))
        user=event.get('UserData')
        inner=[x for k,x in user.items() if isinstance(x,dict) and not k.startswith('#')] if isinstance(user,dict) else []
        return dict(provider),text(system.get('EventID')),text(system.get('Computer')),text(system.get('EventRecordID')),\
               [text(part(system,'TimeCreated').get('SystemTime'))],once(pairs(event.get('EventData'),name.lower() in CLASSIC)),\
               [p for x in inner for p in pairs(x,False)]
    beat=obj.get('winlog') if isinstance(obj.get('winlog'),dict) else obj if isinstance(obj.get('event_data'),dict) else None
    if beat:
        name=text(beat.get('provider_name') or beat.get('source_name'))
        if not name or 'event_id' not in beat:
            return None
        return dict(Name=name),text(beat['event_id']),text(beat.get('computer_name')),text(beat.get('record_id') or beat.get('record_number')),\
               [text(obj.get('@timestamp'))],once(pairs(beat.get('event_data'),name.lower() in CLASSIC or name.lower().startswith('mssql'))),\
               pairs(beat.get('user_data'),False)
    name=text(next((obj[k] for k in ('SourceName','ProviderName','Provider_Name','source_name','EventSourceName','Provider') if obj.get(k)),None)) or ONLY.get(text(obj.get('Channel')).lower(),'')
    if not name or 'EventID' not in obj:
        return None
    low=name.lower()
    data=column(obj.get('EventData'))+[(k,text(v)) for k,v in obj.items() if k.lower() not in COVER]
    if obj.get('Message') and (low=='powershell' or low.startswith('mssql')):
        data.append(('',text(obj['Message'])))
    return dict(Name=name),text(obj['EventID']),text(obj.get('Hostname') or obj.get('Computer') or obj.get('computer_name')),text(obj.get('RecordNumber')),\
           [text(obj.get(k)) for k in ('TimeCreated','@timestamp','TimeGenerated','EventTime')],once(data),[]

def objects(data):
    """Each record of the file, or None for a line that is not complete JSON."""
    if data.lstrip()[:1]=='[':
        try:
            yield from json.loads(data)
        except (ValueError,RecursionError):
            yield None
        return
    for line in data.split('\n'):
        if line.strip():
            try:
                yield json.loads(line) if len(line)<LIMIT else None
            except (ValueError,RecursionError):
                yield None

def looks_like(data):
    head=data[:65536].lstrip()
    if head[:1] not in ('{','['):
        return False
    try:
        # A list may start with a line break. Its first object is enough to tell.
        first,_=json.JSONDecoder().raw_decode(data[:4*1024*1024].lstrip().lstrip('[').lstrip())
    except (ValueError,RecursionError):
        return False
    return record(first) is not None
