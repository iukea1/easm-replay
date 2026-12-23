import argparse, json, os, sys
from pathlib import Path
import psycopg
from . import db, replay
from .evidence import LocalEvidence, S3Evidence, encode, digest, for_tenant

def main():
    """One line on stderr for what the user can put right; a traceback is for bugs."""
    try: command()
    except (ValueError,LookupError,OSError,db.Misconfigured,psycopg.OperationalError) as e:
        sys.exit('error: '+' '.join(str(e).split()))

def connect(dsn,tenant):
    try: psycopg.conninfo.conninfo_to_dict(dsn)
    except psycopg.ProgrammingError: raise ValueError('DATABASE_URL or --dsn is not a valid connection string') from None  # the original quotes the password
    return db.connect(dsn,tenant)

def command():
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
    store=S3Evidence(a.bucket) if a.bucket else LocalEvidence(a.local)
    t=a.tenant
    with connect(a.dsn,t) as conn:
        if a.command=='register':
            rows=[json.loads(line) for line in Path(a.file).read_text(encoding='utf-8').split('\n') if line.strip()]
            data=encode(rows); version=for_tenant(store,t).put(a.key,data)
            result=replay.register(conn,t,a.key,version,digest(data),len(rows))
        elif a.command=='start': result=replay.start(conn,t)
        elif a.command=='run': result=replay.run(conn,store,t,a.projection,a.catch_up)
        elif a.command=='promote': result=replay.promote(conn,t,a.projection,a.allow_quarantine,actor='operator')
        else: result=getattr(replay,a.command)(conn,t,a.projection)
        print(json.dumps(result,indent=2))
if __name__=='__main__': main()
