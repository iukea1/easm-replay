"""PostgreSQL projection orchestration. One transaction per evidence chunk."""
from .pipeline import VERSION, normalize, asset_id
from .evidence import records
import json

def lock(conn, tenant):
    conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',(tenant,))

def watermark(conn,t):
    return conn.execute('SELECT coalesce(max(id),0) FROM evidence_objects WHERE tenant=%s',(t,)).fetchone()[0]

def register(conn,t,key,version,sha,count):
    with conn.transaction():
        lock(conn,t)
        conn.execute('INSERT INTO tenants(id) VALUES(%s) ON CONFLICT DO NOTHING',(t,))
        conn.execute('INSERT INTO evidence_objects(tenant,object_key,version_id,sha256,record_count) VALUES(%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING',(t,key,version,sha,count))
        row=conn.execute('SELECT id,version_id,sha256,record_count FROM evidence_objects WHERE tenant=%s AND object_key=%s',(t,key)).fetchone()
        if tuple(row[1:]) != (version,sha,count): raise ValueError('catalog collision')
        return row[0]

def start(conn,t):
    with conn.transaction():
        lock(conn,t)
        conn.execute('INSERT INTO pipeline_versions VALUES(%s,%s::jsonb) ON CONFLICT DO NOTHING',(VERSION,json.dumps({'normalizer':VERSION,'correlation':VERSION})))
        p=conn.execute("INSERT INTO projections(tenant,pipeline,status,watermark) VALUES(%s,%s,'building',%s) RETURNING id",(t,VERSION,watermark(conn,t))).fetchone()[0]
        conn.execute('INSERT INTO replay_runs(tenant,projection) VALUES(%s,%s)',(t,p))
        return p

def write_observation(conn,t,p,e,seq,o):
    cur=conn.execute('INSERT INTO observations VALUES(%s,%s,%s,%s,%s,%s,%s::jsonb) ON CONFLICT DO NOTHING',(t,p,o['id'],e,seq,o['observed_at'],json.dumps(o)))
    if not cur.rowcount: return
    at=o['observed_at']
    for a in o['assets']:
        conn.execute('INSERT INTO assets VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(tenant,projection,id) DO UPDATE SET first_seen=least(assets.first_seen,excluded.first_seen),last_seen=greatest(assets.last_seen,excluded.last_seen)',(t,p,asset_id(a),*a,at,at))
    for a,r,b in o['edges']:
        src,dst=asset_id(a),asset_id(b)
        conn.execute('INSERT INTO asset_edges VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(tenant,projection,src,relation,dst) DO UPDATE SET first_seen=least(asset_edges.first_seen,excluded.first_seen),last_seen=greatest(asset_edges.last_seen,excluded.last_seen)',(t,p,src,r,dst,at,at))
        conn.execute('INSERT INTO edge_evidence VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING',(t,p,src,r,dst,o['id']))

def run(conn,store,t,p,catch_up=False):
    # Serialize runners for a projection using transaction row locks. Catalog watermark is frozen unless explicitly extended.
    with conn.transaction():
        lock(conn,t)
        row=conn.execute('SELECT pipeline,status,watermark FROM projections WHERE tenant=%s AND id=%s FOR UPDATE',(t,p)).fetchone()
        if not row or row[0]!=VERSION or row[1] not in ('building','ready'): raise ValueError('invalid projection or pipeline version')
        limit=watermark(conn,t) if catch_up else row[2]
        conn.execute("UPDATE projections SET status='building',watermark=%s WHERE tenant=%s AND id=%s",(limit,t,p))
        conn.execute("UPDATE replay_runs SET status='running',error=NULL WHERE tenant=%s AND projection=%s",(t,p))
    try:
        while True:
            with conn.transaction():
                state=conn.execute('SELECT status,watermark FROM projections WHERE tenant=%s AND id=%s FOR UPDATE',(t,p)).fetchone()
                if state[0]!='building': return
                cp=conn.execute('SELECT checkpoint FROM replay_runs WHERE tenant=%s AND projection=%s',(t,p)).fetchone()[0]
                row=conn.execute('SELECT id,object_key,version_id,sha256,record_count FROM evidence_objects WHERE tenant=%s AND id>%s AND id<=%s ORDER BY id LIMIT 1',(t,cp,state[1])).fetchone()
                if row is None:
                    conn.execute("UPDATE projections SET status='ready' WHERE tenant=%s AND id=%s",(t,p))
                    conn.execute("UPDATE replay_runs SET status='complete' WHERE tenant=%s AND projection=%s",(t,p)); return
                e,key,version,sha,count=row
                for seq,raw,error in records(store.read(key,version),sha,count):
                    if error is None:
                        try: o=normalize(raw,e,seq)
                        except (ValueError,KeyError,TypeError,AttributeError,UnicodeError) as exc: error=str(exc)
                    if error is not None:
                        conn.execute('INSERT INTO quarantine VALUES(%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING',(t,p,e,seq,error[:2000]))
                    else: write_observation(conn,t,p,e,seq,o)
                conn.execute('UPDATE replay_runs SET checkpoint=%s WHERE tenant=%s AND projection=%s',(e,t,p))
    except Exception as exc:
        with conn.transaction():
            conn.execute("UPDATE replay_runs SET status='failed',error=%s WHERE tenant=%s AND projection=%s",(str(exc)[:2000],t,p))
        raise

def summary(conn,t,p):
    return {table:conn.execute(f'SELECT count(*) FROM {table} WHERE tenant=%s AND projection=%s',(t,p)).fetchone()[0] for table in ('observations','assets','asset_edges','quarantine')}

def compare(conn,t,p):
    active=conn.execute('SELECT active_projection FROM tenants WHERE id=%s',(t,)).fetchone()[0]
    result={'candidate':summary(conn,t,p),'active':summary(conn,t,active) if active else None}
    if active:
        for label,a,b in [('added',p,active),('removed',active,p)]:
            result[label]=conn.execute('SELECT count(*) FROM (SELECT id FROM assets WHERE tenant=%s AND projection=%s EXCEPT SELECT id FROM assets WHERE tenant=%s AND projection=%s) x',(t,a,t,b)).fetchone()[0]
    return result

def promote(conn,t,p,allow_quarantine=False):
    with conn.transaction():
        lock(conn,t)
        row=conn.execute('SELECT status,watermark FROM projections WHERE tenant=%s AND id=%s FOR UPDATE',(t,p)).fetchone()
        if not row or row[0]!='ready' or row[1]!=watermark(conn,t): raise ValueError('candidate not ready or stale; catch up first')
        if not allow_quarantine and summary(conn,t,p)['quarantine']: raise ValueError('quarantined records require explicit review')
        conn.execute("UPDATE projections SET status='retired' WHERE tenant=%s AND status='active'",(t,))
        conn.execute("UPDATE projections SET status='active' WHERE tenant=%s AND id=%s",(t,p))
        conn.execute('UPDATE tenants SET active_projection=%s WHERE id=%s',(p,t))
