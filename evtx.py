# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Windows event log (.evtx) reader in plain Python. Works on any system, read-only.

Damaged records are counted and skipped. Offsets and sizes in the file are never trusted.
"""
import re, struct, uuid, zlib
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

CHUNK=65536
DEPTH=48
# One record holds at most 64 KB. Templates that call each other could still unfold without end.
NODES,LETTERS=50000,4000000
EPOCH=datetime(1601,1,1,tzinfo=timezone.utc)
FIXED={3:'<b',4:'<B',5:'<h',6:'<H',7:'<i',8:'<I',9:'<q',10:'<Q',11:'<f',12:'<d'}
BAD=re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]')
class Damaged(ValueError):
    pass

def filetime(n):
    try:
        return (EPOCH+timedelta(seconds=n//10**7)).strftime('%Y-%m-%dT%H:%M:%S.')+f'{n%10**7:07}Z'
    except OverflowError:
        raise Damaged('Impossible time')

def sid(b):
    if len(b)<8 or len(b)<8+4*b[1]:
        raise Damaged('Short SID')
    return '-'.join(['S',str(b[0]),str(int.from_bytes(b[2:8],'big'))]+[str(x) for x in struct.unpack_from('<%dI'%b[1],b,8)])

def text(b):
    return BAD.sub('?',b if isinstance(b,str) else b.decode('utf-16-le','replace'))

def value(kind,b):
    """One substitution value as text, or a list for string and number arrays."""
    if kind==0 or not b:
        return [] if kind&0x80 else ''
    if kind==1:
        return text(b.decode('utf-16-le','replace').rstrip('\0'))
    if kind==2:
        return BAD.sub('?',b.rstrip(b'\0').decode('cp1252','replace'))
    if kind in FIXED:
        n=struct.unpack_from(FIXED[kind],b)[0]
        return repr(n) if kind in (11,12) else str(n)
    if kind==13:
        return 'true' if any(b[:4]) else 'false'
    if kind==14:
        return b.hex().upper()
    if kind==15:
        return '{'+str(uuid.UUID(bytes_le=b[:16])).upper()+'}'
    if kind in (16,20,21):
        return hex(int.from_bytes(b[:8],'little'))
    if kind==17:
        return filetime(struct.unpack_from('<Q',b)[0])
    if kind==18:
        y,mo,_,d,h,mi,s,ms=struct.unpack_from('<8H',b)
        return f'{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{ms:03}Z'
    if kind==19:
        return sid(b)
    if kind==0x81:
        return [BAD.sub('?',s) for s in b.decode('utf-16-le','replace').removesuffix('\0').split('\0')]
    if kind&0x80 and kind&0x7f in FIXED:
        size=struct.calcsize(FIXED[kind&0x7f])
        return [value(kind&0x7f,b[i:i+size]) for i in range(0,len(b)-size+1,size)]
    return b.hex().upper()

class Chunk:
    def __init__(self,data):
        self.b=data
        self.names={}
        self.templates={}
        self.labels={}
    def name(self,p):
        """Name stored at p, and the offset after it."""
        if p not in self.names:
            count=struct.unpack_from('<H',self.b,p+6)[0]
            end=p+8+2*count
            if end+2>len(self.b):
                raise Damaged('Name outside chunk')
            self.names[p]=text(self.b[p+8:end]),end+2
        return self.names[p]
    def named(self,p):
        """Read a name reference at p. The name may be stored inline."""
        where=struct.unpack_from('<I',self.b,p)[0]
        name,end=self.name(where)
        return name,end if where==p+4 else p+4
    def label(self,p,end):
        """Provider and event number of a record without decoding it, or None when that needs a full read."""
        b=self.b
        if b[p:p+1]!=b'\x0f' or b[p+4:p+5]!=b'\x0c':
            return None
        where=struct.unpack_from('<I',b,p+10)[0]
        if where not in self.templates:
            return None
        if where not in self.labels:
            found=dict(Provider=None,EventID=None)
            for event in self.templates[where] or ():
                for part in event[3] if isinstance(event,tuple) and event[0]=='el' else ():
                    for el in part[3] if isinstance(part,tuple) and part[0]=='el' and part[1]=='System' else ():
                        if isinstance(el,tuple) and el[0]=='el':
                            if el[1]=='Provider':
                                found['Provider']=next((v[0] for k,v in el[2] if k=='Name' and len(v)==1 and isinstance(v[0],str)),None)
                            elif el[1]=='EventID' and len(el[3])==1:
                                found['EventID']=el[3][0]
            self.labels[where]=found
        found=self.labels[where]
        if found['Provider'] is None or found['EventID'] is None:
            return None
        ident=found['EventID']
        if isinstance(ident,str):
            return found['Provider'],int(ident)
        at=p+14
        if where==at:
            at=where+24+struct.unpack_from('<I',b,where+20)[0]
        count=struct.unpack_from('<I',b,at)[0]
        if ident[0]!='sub' or ident[1]>=count or at+4+4*count>end:
            return None
        sizes=[struct.unpack_from('<HB',b,at+4+4*i) for i in range(ident[1]+1)]
        start=at+4+4*count+sum(s for s,_ in sizes[:-1])
        return (found['Provider'],struct.unpack_from('<H',b,start)[0]) if sizes[-1]==(2,6) else None
    def tree(self,p,end,depth=0,nested=False):
        """Compile binary XML to items: str, ('sub',index,optional), ('el',name,attrs,items), ('tpl',...)."""
        if depth>DEPTH:
            raise Damaged('Nested too deeply')
        b=self.b
        root=[]
        stack=[root]
        while p<end:
            token=b[p]
            kind=token&0x3f
            if kind==0:
                return root,p+1
            if kind==0x0f:
                p+=4
            elif kind==1:
                p+=5 if nested else 7
                name,p=self.named(p)
                attrs=[]
                if token&0x40:
                    size=struct.unpack_from('<I',b,p)[0]
                    p+=4
                    stop=p+size
                    if stop>end:
                        raise Damaged('Attributes outside record')
                    while p<stop and b[p]&0x3f==6:
                        key,p=self.named(p+1)
                        val=[]
                        while p<stop and b[p]&0x3f in (5,8,9,13,14):
                            item,p=self.leaf(p)
                            val.append(item)
                        attrs.append((key,val))
                items=[]
                stack[-1].append(('el',name,attrs,items))
                stack.append(items)
                if len(stack)>DEPTH:
                    raise Damaged('Nested too deeply')
            elif kind==2:
                p+=1
            elif kind in (3,4):
                p+=1
                stack.pop()
                if not stack:
                    raise Damaged('Unbalanced element')
            elif kind==12:
                item,p=self.template(p,end,depth)
                stack[-1].append(item)
            elif kind==10:
                _,p=self.named(p+1)
            elif kind==11:
                p+=3+2*struct.unpack_from('<H',b,p+1)[0]
            else:
                item,p=self.leaf(p)
                stack[-1].append(item)
        return root,p
    def leaf(self,p):
        b=self.b
        kind=b[p]&0x3f
        if kind in (5,7):
            p+=2 if kind==5 else 1
            count=struct.unpack_from('<H',b,p)[0]
            end=p+2+2*count
            if end>len(b):
                raise Damaged('Text outside chunk')
            return text(b[p+2:end]),end
        if kind==8:
            return BAD.sub('?',chr(struct.unpack_from('<H',b,p+1)[0])),p+3
        if kind==9:
            name,p=self.named(p+1)
            return {'amp':'&','lt':'<','gt':'>','quot':'"','apos':"'"}.get(name,'&'+name+';'),p
        if kind in (13,14):
            return ('sub',struct.unpack_from('<H',b,p+1)[0],kind==14),p+4
        raise Damaged('Unknown token %#x'%b[p])
    def template(self,p,end,depth):
        b=self.b
        where=struct.unpack_from('<I',b,p+6)[0]
        p+=10
        size=struct.unpack_from('<I',b,where+20)[0]
        body=where+24
        if body+size>len(b):
            raise Damaged('Template outside chunk')
        if where not in self.templates:
            self.templates[where]=None
            self.templates[where]=self.tree(body,body+size,depth+1)[0]
        items=self.templates[where]
        if items is None:
            raise Damaged('Template contains itself')
        if where==p:
            p=body+size
        count=struct.unpack_from('<I',b,p)[0]
        p+=4
        start=p+4*count
        if start>end:
            raise Damaged('Values outside record')
        values=[]
        for i in range(count):
            length,kind=struct.unpack_from('<HB',b,p+4*i)
            if start+length>end:
                raise Damaged('Value outside record')
            if kind==0x21 and length:
                values.append(('xml',self.fragment(start,start+length,depth+1)))
            else:
                values.append((kind,value(kind,b[start:start+length])))
            start+=length
        return ('tpl',items,values),start
    def whole(self,p,end):
        # Some exports write records without a template. Those omit two header bytes, and read the
        # usual way they give nonsense, with or without an error.
        try:
            items=self.tree(p,end)[0]
            if any(i[0]=='tpl' or i[:2]==('el','Event') for i in items if isinstance(i,tuple)):
                return items
        except (Damaged,struct.error,IndexError):
            pass
        return self.tree(p,end,0,True)[0]
    def fragment(self,p,end,depth):
        # Fragments normally hold a template. Bare elements omit two header bytes.
        try:
            return self.tree(p,end,depth)[0]
        except (Damaged,struct.error,IndexError):
            return self.tree(p,end,depth,True)[0]

def spend(left,letters):
    left[0]-=1
    left[1]-=letters
    if min(left)<0:
        raise Damaged('Record unfolds too far')

def build(items,values,parent,left):
    """Append compiled items to an element. left holds how many nodes and letters may still be added."""
    lone=lambda inner:inner[0] if len(inner)==1 and isinstance(inner[0],tuple) and inner[0][0]=='sub' else None
    for item in items:
        spend(left,0)
        if isinstance(item,str):
            add(parent,item,left)
        elif item[0]=='sub':
            if item[1]<len(values):
                kind,v=values[item[1]]
                if kind=='xml':
                    build(v,(),parent,left)
                else:
                    add(parent,'\n'.join(v) if isinstance(v,list) else v,left)
        elif item[0]=='tpl':
            build(item[1],item[2],parent,left)
        else:
            _,name,attrs,inner=item
            only=lone(inner)
            if only and only[2] and only[1]<len(values) and values[only[1]][0]==0:
                continue
            # An array fills one element per entry.
            many=None
            if only and only[1]<len(values):
                v=values[only[1]][1]
                many=v if values[only[1]][0]!='xml' and isinstance(v,list) else None
            for one in many if many is not None else (None,):
                spend(left,len(name))
                el=ET.SubElement(parent,name.split(':')[-1])
                for key,val in attrs:
                    if len(val)==1 and isinstance(val[0],tuple) and val[0][2] and (
                            val[0][1]>=len(values) or values[val[0][1]][0]==0 or values[val[0][1]][1]==''):
                        continue
                    whole=''.join(v if isinstance(v,str) else plain(values,v[1]) for v in val[:100])
                    spend(left,len(key)+len(whole))
                    el.set(key,whole)
                if one is None:
                    build(inner,values,el,left)
                else:
                    spend(left,len(one))
                    el.text=one

def plain(values,i):
    if i>=len(values) or values[i][0]=='xml':
        return ''
    v=values[i][1]
    return '\n'.join(v) if isinstance(v,list) else v

def add(el,s,left):
    if s:
        spend(left,len(s))
        if len(el):
            el[-1].tail=(el[-1].tail or '')+s
        else:
            el.text=(el.text or '')+s

def layout(raw):
    """Offsets of the chunks, oldest first, and how many damaged ones were passed over."""
    if raw[:8]!=b'ElfFile\0':
        raise ValueError('Not a Windows event log file')
    start=struct.unpack_from('<H',raw,40)[0] if len(raw)>=42 else 4096
    found,damaged=[],0
    for at in range(start or 4096,len(raw)-511,CHUNK):
        if raw[at:at+8]==b'ElfChnk\0':
            found.append((struct.unpack_from('<Q',raw,at+24)[0],at))
        elif any(raw[at:at+512]):
            damaged+=1
    # The oldest chunk can sit anywhere once a log has wrapped.
    return [at for _,at in sorted(found)],damaged

def records(raw,notes,wanted=None,offsets=None):
    """Yield (record number, Event element). Fills notes with what could not be read.

    wanted(provider, event number) may turn a record down. Then None is given in place of the element.
    """
    damaged=0
    if offsets is None:
        offsets,damaged=layout(raw)
    notes.update(damaged=damaged,chunks_changed=0,gaps=[],first=None,last=None)
    last=None
    for at in offsets:
        b=raw[at:at+CHUNK]
        free=min(struct.unpack_from('<I',b,48)[0],len(b))
        if zlib.crc32(b[512:free])!=struct.unpack_from('<I',b,52)[0] or zlib.crc32(b[:120]+b[128:512])!=struct.unpack_from('<I',b,124)[0]:
            notes['chunks_changed']+=1
        chunk=Chunk(b)
        p=512
        while p+28<=free:
            magic,size,number=struct.unpack_from('<IIQ',b,p)
            if magic!=0x2a2a or size<28 or p+size>len(b):
                notes['damaged']+=1
                break
            stored=number
            try:
                label=chunk.label(p+24,p+size-4) if wanted else None
                if label and not wanted(*label):
                    yield number,None
                    if last is None:
                        notes['first']=stored
                    elif stored!=last+1:
                        notes['gaps'].append([last,stored])
                    last=notes['last']=stored
                    p+=size
                    continue
                items=chunk.whole(p+24,p+size-4)
                top=ET.Element('top')
                build(items,(),top,[NODES,LETTERS])
                if not len(top):
                    raise Damaged('No event')
            except (Damaged,struct.error,IndexError,KeyError,ValueError,RecursionError):
                notes['damaged']+=1
            else:
                # Exports renumber the stored records but keep the original EventRecordID.
                seen=top[0].findtext('System/EventRecordID','')
                number=int(seen) if seen.isdecimal() and len(seen)<21 else number
                yield number,top[0]
            if last is None:
                notes['first']=stored
            elif stored!=last+1:
                notes['gaps'].append([last,stored])
            last=notes['last']=stored
            p+=size
