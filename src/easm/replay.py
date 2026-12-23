"""PostgreSQL projection orchestration. One transaction per evidence chunk, then one per run."""
from .pipeline import VERSION, normalize, asset_id
from .evidence import check_key, for_tenant, records
from .inventory import audit, exists
import json
from psycopg.errors import LockNotAvailable

def lock(conn, tenant):
    conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',(tenant,))

def watermark(conn,t):
    return conn.execute('SELECT coalesce(max(id),0) FROM evidence_objects WHERE tenant=%s',(t,)).fetchone()[0]

def known(conn,t):
    # For a restricted role another tenant is as invisible as one that does not exist.
    if not conn.execute('SELECT 1 FROM tenants WHERE id=%s',(t,)).fetchone(): raise ValueError(f"no tenant '{t}'. Create it with: easm-admin tenant create {t}")

def register(conn,t,key,version,sha,count):
    check_key(t,key)
    with conn.transaction():
        lock(conn,t)
        known(conn,t)
        conn.execute('INSERT INTO evidence_objects(tenant,object_key,version_id,sha256,record_count) VALUES(%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING',(t,key,version,sha,count))
        row=conn.execute('SELECT id,version_id,sha256,record_count FROM evidence_objects WHERE tenant=%s AND object_key=%s',(t,key)).fetchone()
        if tuple(row[1:]) != (version,sha,count): raise ValueError('catalog collision')
        return row[0]

def start(conn,t):
    with conn.transaction():
        lock(conn,t)
        known(conn,t)
        conn.execute('INSERT INTO pipeline_versions VALUES(%s,%s::jsonb) ON CONFLICT DO NOTHING',(VERSION,json.dumps({'normalizer':VERSION,'correlation':VERSION})))
        p=conn.execute("INSERT INTO projections(tenant,pipeline,status,watermark) VALUES(%s,%s,'building',%s) RETURNING id",(t,VERSION,watermark(conn,t))).fetchone()[0]
        conn.execute('INSERT INTO replay_runs(tenant,projection) VALUES(%s,%s)',(t,p))
        return p

def write_chunk(conn,t,p,e,found,damaged):
    """All records of a chunk in a few batches, because one statement for each takes forever on large scans."""
    seen,edges,cited={},{},[]
    def widen(rows,key,at):
        first,last=rows.get(key,(at,at)); rows[key]=(min(first,at),max(last,at))  # ISO texts in UTC sort by time
    for _,o in found:
        for a in o['assets']: widen(seen,(asset_id(a),*a),o['observed_at'])
        for a,r,b in o['edges']:
            edge=(asset_id(a),r,asset_id(b)); widen(edges,edge,o['observed_at']); cited.append((t,p,*edge,o['id']))
    with conn.cursor() as cursor:
        for query,rows in (
            ('INSERT INTO quarantine VALUES(%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING',[(t,p,e,seq,printable(error)) for seq,error in damaged]),
            ('INSERT INTO observations VALUES(%s,%s,%s,%s,%s,%s,%s::jsonb) ON CONFLICT DO NOTHING',[(t,p,o['id'],e,seq,o['observed_at'],json.dumps(o)) for seq,o in found]),
            ('INSERT INTO assets VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(tenant,projection,id) DO UPDATE SET first_seen=least(assets.first_seen,excluded.first_seen),last_seen=greatest(assets.last_seen,excluded.last_seen)',[(t,p,*key,*times) for key,times in seen.items()]),
            ('INSERT INTO asset_edges VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(tenant,projection,src,relation,dst) DO UPDATE SET first_seen=least(asset_edges.first_seen,excluded.first_seen),last_seen=greatest(asset_edges.last_seen,excluded.last_seen)',[(t,p,*key,*times) for key,times in edges.items()]),
            ('INSERT INTO edge_evidence VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING',cited)):
            if rows: cursor.executemany(query,rows)

MAX_KEY=500  # characters; PostgreSQL cannot index much longer ones

def storable(o):
    # PostgreSQL text holds neither NUL nor half a surrogate pair.
    text=''.join([o['source'],*(part for a in o['assets'] for part in a)])
    if '\0' in text: raise ValueError('text contains a NUL character')
    text.encode()
    if any(len(key)>MAX_KEY for _,key in o['assets']): raise ValueError('asset name is too long')
    return o

def printable(text): return text.replace('\0','\\0').encode(errors='backslashreplace').decode()[:2000]

def run(conn,store,t,p,catch_up=False):
    from . import runs  # it builds on this module
    store=for_tenant(store,t)
    # Serialize runners for a projection using transaction row locks. Catalog watermark is frozen unless explicitly extended.
    with conn.transaction():
        lock(conn,t)
        row=conn.execute('SELECT pipeline,status,watermark FROM projections WHERE tenant=%s AND id=%s FOR UPDATE',(t,p)).fetchone()
        if not row or row[0]!=VERSION or row[1] not in ('building','ready'): raise ValueError('invalid projection or pipeline version')
        limit=watermark(conn,t) if catch_up else row[2]
        conn.execute("UPDATE projections SET status='building',watermark=%s WHERE tenant=%s AND id=%s",(limit,t,p))
        conn.execute("UPDATE replay_runs SET status='running',error=NULL WHERE tenant=%s AND projection=%s",(t,p))
    cp=None
    try:
        while True:
            with conn.transaction():
                state=conn.execute('SELECT status,watermark FROM projections WHERE tenant=%s AND id=%s FOR UPDATE',(t,p)).fetchone()
                if state[0]!='building': return
                cp=conn.execute('SELECT checkpoint FROM replay_runs WHERE tenant=%s AND projection=%s',(t,p)).fetchone()[0]
                row=conn.execute('SELECT id,object_key,version_id,sha256,record_count FROM evidence_objects WHERE tenant=%s AND id>%s AND id<=%s AND kind=%s ORDER BY id LIMIT 1',(t,cp,state[1],'events')).fetchone()
                if row is None:
                    # A run is read as a whole, so its snapshot waits until all chunks are done.
                    if runs.write_snapshot(conn,store,t,p,state[1]): continue
                    conn.execute("UPDATE projections SET status='ready' WHERE tenant=%s AND id=%s",(t,p))
                    conn.execute("UPDATE replay_runs SET status='complete' WHERE tenant=%s AND projection=%s",(t,p)); return
                e,key,version,sha,count=row
                found,damaged=[],[]
                for seq,raw,error in records(store.read(key,version),sha,count):
                    if error is None:
                        # Any failure is the record's: scanned servers wrote parts of it, and it must not stop the run.
                        try: o=storable(normalize(raw,e,seq))
                        except Exception as exc: error=str(exc) or type(exc).__name__
                    if error is not None: damaged.append((seq,error))
                    else: found.append((seq,o))
                write_chunk(conn,t,p,e,found,damaged)
                conn.execute('UPDATE replay_runs SET checkpoint=%s WHERE tenant=%s AND projection=%s',(e,t,p))
    except Exception as exc:
        with conn.transaction():
            # Another runner may have got further, or finished, in the meantime.
            conn.execute("UPDATE replay_runs r SET status='failed',error=%s FROM projections p WHERE r.tenant=%s AND r.projection=%s AND p.tenant=r.tenant AND p.id=r.projection AND p.status='building' AND r.checkpoint=coalesce(%s::bigint,r.checkpoint)",(printable(str(exc)),t,p,cp))
        raise

def summary(conn,t,p):
    return {table:conn.execute(f'SELECT count(*) FROM {table} WHERE tenant=%s AND projection=%s',(t,p)).fetchone()[0] for table in ('observations','assets','asset_edges','quarantine')}

def compare(conn,t,p):
    if not exists(conn,t,p): raise LookupError(f'no projection {p}')
    active=conn.execute('SELECT active_projection FROM tenants WHERE id=%s',(t,)).fetchone()[0]
    result={'candidate':summary(conn,t,p),'active':summary(conn,t,active) if active else None}
    if active:
        for label,a,b in [('added',p,active),('removed',active,p)]:
            result[label]=conn.execute('SELECT count(*) FROM (SELECT id FROM assets WHERE tenant=%s AND projection=%s EXCEPT SELECT id FROM assets WHERE tenant=%s AND projection=%s) x',(t,a,t,b)).fetchone()[0]
    return result

def promote(conn,t,p,allow_quarantine=False,actor='operator',actor_id=None):
    from . import runs
    with conn.transaction():
        lock(conn,t)
        # A run holds this row while it works on a chunk. Waiting for it would keep a connection from other tenants.
        try: row=conn.execute('SELECT status,watermark FROM projections WHERE tenant=%s AND id=%s FOR UPDATE NOWAIT',(t,p)).fetchone()
        except LockNotAvailable: raise ValueError('candidate is still being built') from None
        if not row or row[0]!='ready' or row[1]!=watermark(conn,t) or runs.missing(conn,t,p): raise ValueError('candidate not ready or stale; catch up first')
        quarantined=summary(conn,t,p)['quarantine']
        if quarantined and not allow_quarantine: raise ValueError('quarantined records require explicit review')
        previous=conn.execute('SELECT active_projection FROM tenants WHERE id=%s',(t,)).fetchone()[0]
        conn.execute("UPDATE projections SET status='retired' WHERE tenant=%s AND status='active'",(t,))
        conn.execute("UPDATE projections SET status='active' WHERE tenant=%s AND id=%s",(t,p))
        conn.execute('UPDATE tenants SET active_projection=%s WHERE id=%s',(p,t))
        audit(conn,t,'projection_promoted',{'projection':p,'previous':previous,'quarantined':quarantined},actor,actor_id)
