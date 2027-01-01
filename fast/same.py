# Copyright (C) 2026 KevinMcalester
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check that the Rust reader and the Python reader give the same events, notes and errors.

    python fast/same.py FOLDER [--broken N] [--part I/K]

--broken N also damages N copies of random blocks and compares those. --part splits the work.
"""
import argparse, random, sys, tempfile, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
sys.dont_write_bytecode=True
import evidence, evtx

def plain(raw):
    """What section() would say for the whole file, in the words of the notes."""
    offsets,damaged=evtx.layout(raw)
    rows,n=evidence.section(raw,offsets)
    return rows,dict(damaged=damaged+n['damaged'],chunks_changed=n['chunks_changed'],gaps=[list(g) for g in n['gaps']],total=n['total'],ignored=n['skipped']+damaged+n['damaged'])

def compare(path,raw,tool):
    notes={}
    a=evidence.fast(path,tool,0,notes)
    b,want=plain(raw)
    if a is None:
        return 'the fast reader gave up',len(b)
    if notes!=want:
        return 'notes differ: '+str({k:(notes[k],want[k]) for k in want if notes[k]!=want[k]})[:300],len(b)
    if a!=b:
        x,y=next(((x,y) for x,y in zip(a,b) if x!=y),(len(a),len(b)))
        return f'events differ: {str(x)[:300]} / {str(y)[:300]}',len(b)
    return '',len(b)

def main():
    p=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('folder',type=Path)
    p.add_argument('--broken',type=int,default=0)
    p.add_argument('--part',default='0/1')
    p.add_argument('--largest',type=int,default=10**12,help='skip files above this many bytes')
    a=p.parse_args()
    tool=evidence.fast_reader()
    if not tool:
        sys.exit('Build it first: cargo build --release in the fast folder')
    i,k=map(int,a.part.split('/'))
    files=sorted((f for f in a.folder.rglob('*.evtx') if f.stat().st_size<=a.largest),key=lambda f:(-f.stat().st_size,f.name))[i::k]
    bad=events=0
    begin=time.time()
    for f in files:
        wrong,n=compare(f,f.read_bytes(),tool)
        events+=n
        if wrong:
            bad+=1
            print(f.name,wrong)
    print(f'{len(files)} files, {events} events, {bad} different, {time.time()-begin:.0f}s')
    if a.broken:
        r=random.Random(i)
        begin=time.time()
        bad=lost=0
        # Blocks that hold records both readers care about, or the test would say little.
        rich=[]
        for f in files:
            if f.stat().st_size>100000 and plain(f.read_bytes()[:4096+2*evtx.CHUNK])[0]:
                rich.append(f)
        with tempfile.TemporaryDirectory() as d:
            for t in range(a.broken if rich else 0):
                raw=r.choice(rich).read_bytes()
                at=4096+evtx.CHUNK*r.randrange((len(raw)-4096)//evtx.CHUNK)
                b=bytearray(raw[:4096]+raw[at:at+evtx.CHUNK])
                for _ in range(r.choice((1,3,10,60))):
                    b[r.randrange(4096+512,len(b))]=r.choice((0,1,0xff,0x0c,0x0d,0x0e,r.randrange(256)))
                path=Path(d)/f'{t}.evtx'
                path.write_bytes(b)
                wrong,n=compare(path,bytes(b),tool)
                lost+=plain(bytes(b))[1]['damaged']
                if wrong:
                    bad+=1
                    if bad<=5:
                        print('broken copy',t,wrong)
                path.unlink()
        print(f'{a.broken if rich else 0} broken copies from {len(rich)} files, {lost} damaged records, {bad} different, {time.time()-begin:.0f}s')
    sys.exit(bool(bad))

if __name__=='__main__':
    main()
