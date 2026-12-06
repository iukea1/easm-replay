import argparse, json, os
from pathlib import Path
from . import replay
from .evidence import LocalEvidence, S3Evidence, encode, digest

def main():
    p=argparse.ArgumentParser(description='Offline EASM replay reference implementation')
    p.add_argument('--tenant',required=True); p.add_argument('--dsn',default=os.getenv('DATABASE_URL'))
    p.add_argument('--local',default='./evidence'); p.add_argument('--bucket',default=os.getenv('EVIDENCE_BUCKET'))
    sub=p.add_subparsers(dest='command',required=True)
    s=sub.add_parser('register'); s.add_argument('file'); s.add_argument('--key',required=True)
    sub.add_parser('start')
    for name in ('run','compare','promote','summary'):
        s=sub.add_parser(name); s.add_argument('projection',type=int)
        if name=='run': s.add_argument('--catch-up',action='store_true')
        if name=='promote': s.add_argument('--allow-quarantine',action='store_true')
    a=p.parse_args()
    if not a.dsn: p.error('DATABASE_URL or --dsn required')
    import psycopg
    store=S3Evidence(a.bucket) if a.bucket else LocalEvidence(a.local)
    with psycopg.connect(a.dsn,autocommit=True) as conn:
        conn.execute('SET search_path=easm,public')
        t=a.tenant
        if a.command=='register':
            if not a.key.startswith(f'tenants/{t}/'): p.error('key must begin tenants/<tenant>/')
            rows=[json.loads(line) for line in Path(a.file).read_text().splitlines() if line.strip()]
            data=encode(rows); version=store.put(a.key,data)
            result=replay.register(conn,t,a.key,version,digest(data),len(rows))
        elif a.command=='start': result=replay.start(conn,t)
        elif a.command=='run': result=replay.run(conn,store,t,a.projection,a.catch_up)
        elif a.command=='promote': result=replay.promote(conn,t,a.projection,a.allow_quarantine)
        else: result=getattr(replay,a.command)(conn,t,a.projection)
        print(json.dumps(result,indent=2))
if __name__=='__main__': main()
