import asyncio
import hmac
import json
import logging
import os
import re
import sqlite3
import shutil
import time
import random
import threading
import hashlib
import contextvars
import uuid
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit
from logging.handlers import RotatingFileHandler
from datetime import datetime, timezone
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path

import httpx
import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, model_validator

logging.basicConfig(level=logging.INFO)
logging.getLogger('httpx').setLevel(logging.WARNING)
logging.getLogger('httpcore').setLevel(logging.WARNING)
log = logging.getLogger('antilag')
BOT_TOKEN = os.environ.get('BOT_TOKEN') or os.environ.get('TELEGRAM_BOT_TOKEN', '')
ADMIN_ID = int(os.environ.get('ADMIN_ID', '0'))
SECRET = os.environ.get('API_SECRET', '')
SERVER = os.environ.get('SERVER_ID', 'survival')
DB = Path(os.environ.get('DATABASE_PATH', '/app/data/antilag.db'))
ID_RE = re.compile(r'ALM-[A-Z0-9-]{1,48}\Z')

# All production database work is serialized through one bounded admission gate.
_worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix='alm-db')
_local = threading.local()
_loop = None
_db_gate = None
_out_wake = None
_cmd_wake = None
_in_wake = None
_socket = None
_tasks = {}
_webhook_ok = False
_last_heartbeat = 0.0
PUBLIC_URL = os.environ.get('PUBLIC_URL', '').rstrip('/')
WEBHOOK_SECRET = os.environ.get('WEBHOOK_SECRET', '')
MAX_BODY = max(65536,min(4*1024*1024,int(os.environ.get('MAX_BODY_BYTES','2097152'))))
MAX_OUTBOX = max(100,min(20000,int(os.environ.get('MAX_OUTBOX','2000'))))
COMMAND_TTL = max(60,int(os.environ.get('COMMAND_TTL_SECONDS','900')))
REQUEST_COOLDOWN = max(60,int(os.environ.get('REQUEST_COOLDOWN_SECONDS','300')))
NOTIFY_COOLDOWN = max(0,int(os.environ.get('NOTIFY_COOLDOWN_SECONDS','20')))
HISTORY_DAYS = max(1,int(os.environ.get('HISTORY_DAYS','30')))
MAX_ATTEMPTS = max(1,min(20,int(os.environ.get('MAX_NOTIFY_ATTEMPTS','8'))))
INBOX_ATTEMPTS = max(1,min(10,int(os.environ.get('INBOX_MAX_ATTEMPTS','3'))))
DELIVERY_CONCURRENCY = max(1,min(4,int(os.environ.get('DELIVERY_CONCURRENCY','3'))))
MAX_DEFERRED = max(100,min(50000,int(os.environ.get('MAX_DEFERRED_NOTIFICATIONS','10000'))))
GLOBAL_RATE = max(1,min(25,int(os.environ.get('TELEGRAM_REQUESTS_PER_SECOND','15'))))
SILENT_MODE = os.environ.get('SILENT_MODE','true').lower() not in ('false','0','no')
NOTIFY_CATEGORIES = set(os.environ.get('NOTIFY_CATEGORIES','incident,request,completion,critical').split(','))
_telegram_rate_lock = None
_next_telegram = 0.0
_telegram_pause_until = 0.0
LEASE_SECONDS = max(60,int(os.environ.get('NOTIFY_LEASE_SECONDS','120')))
MAX_NOTIFY_WAIT = max(NOTIFY_COOLDOWN, int(os.environ.get('MAX_NOTIFY_WAIT_SECONDS','60')))
COMMAND_RETRY = max(5,int(os.environ.get('COMMAND_RETRY_SECONDS','20')))
MAX_HISTORY = max(100,int(os.environ.get('MAX_COMPLETED_INCIDENTS','10000')))
HOUSEKEEPING_BATCH = max(25,min(1000,int(os.environ.get('HOUSEKEEPING_BATCH','200'))))
OVERFLOW_NOTICE_COOLDOWN = max(300,int(os.environ.get('OVERFLOW_NOTICE_COOLDOWN_SECONDS','3600')))
NOTICE_DETAIL_DAYS = max(1,min(90,int(os.environ.get('NOTICE_DETAIL_DAYS','30'))))
DISK_FREE_MIN = max(1,int(os.environ.get('DISK_FREE_MIN_MIB','256')))*1048576
DB_WARN_BYTES = max(1,int(os.environ.get('DB_WARN_MIB','512')))*1048576
WAL_WARN_BYTES = max(1,int(os.environ.get('WAL_WARN_MIB','64')))*1048576
_storage_stats = {}
MASS_BATCH_SECONDS = max(0,min(10,int(os.environ.get('MASS_BATCH_SECONDS','2'))))
MASS_THRESHOLD = max(2,min(16,int(os.environ.get('MASS_THRESHOLD','3'))))
# Detailed notice rows are bounded; overflow is represented in authoritative incident rows and a fixed aggregate.
INSPECTOR = os.environ.get('INSPECTOR_NAME','назначенный администратор')
_task_errors = {}
_log_at = {}
def warn_limited(key,message,*args):
    now=time.monotonic()
    if len(_log_at)>=256 and key not in _log_at:_log_at.pop(next(iter(_log_at)))
    if now-_log_at.get(key,-10000)>60:
        _log_at[key]=now;log.warning(message,*args)

def configure_logs():
    path=os.environ.get('LOG_PATH',str(DB.parent/'bot.log'))
    if path:
        file=Path(path);file.parent.mkdir(parents=True,exist_ok=True)
        h=RotatingFileHandler(file,maxBytes=2*1024*1024,backupCount=3,encoding='utf-8');h.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'));log.addHandler(h)


def wake_events(names):
    if _loop is not None and not _loop.is_closed():
        for name,event in (('out',_out_wake),('cmd',_cmd_wake),('in',_in_wake)):
            if name in names and event is not None:_loop.call_soon_threadsafe(event.set)

class ConnectionView:
    def __init__(self,con):self.con=con
    def _track(self,sql,cur):
        if cur.rowcount<=0:return
        match=re.match(r'\s*(?:INSERT(?: OR \w+)? INTO|REPLACE INTO|UPDATE|DELETE FROM)\s+(\w+)',sql,re.I)
        if not match:return
        table=match.group(1).lower()
        names=getattr(_local,'wakes',set());_local.wakes=names
        if table in ('outbox','notification_deferred') and not re.search(r'UPDATE\s+outbox\s+SET\s+lease=',sql,re.I):names.add('out')
        elif table=='telegram_inbox' and sql.lstrip().upper().startswith('INSERT'):names.add('in')
        elif table in ('management','incidents') and not re.search(r'UPDATE\s+\w+\s+SET\s+(?:sent|unlock_sent)=',sql,re.I):names.add('cmd')
    def execute(self,sql,params=()):
        if sql.strip().upper()=='BEGIN IMMEDIATE' and self.con.in_transaction:
            return self.con.execute('SELECT 1')
        cur=self.con.execute(sql,params);self._track(sql,cur);return cur
    def executemany(self,sql,params):
        cur=self.con.executemany(sql,params);self._track(sql,cur);return cur
    def __getattr__(self,name):return getattr(self.con,name)

@contextmanager
def db():
    con=getattr(_local,'con',None)
    if con is None or getattr(_local,'path',None)!=DB:
        if con is not None:con.close()
        con=sqlite3.connect(DB,timeout=5)
        con.row_factory=sqlite3.Row
        con.execute('PRAGMA busy_timeout=5000')
        _local.con=con;_local.path=DB
    depth=getattr(_local,'depth',0);_local.depth=depth+1
    if depth==0:_local.wakes=set()
    committed=False
    try:
        yield ConnectionView(con)
        if depth==0:con.commit();committed=True
    except BaseException:
        if depth==0:con.rollback()
        raise
    finally:
        _local.depth=depth
        if depth==0:
            if committed:wake_events(getattr(_local,'wakes',set()))
            _local.wakes=set();_local.dirty=False

async def run_db(fn,*args):
    # Reject overload rather than accumulate unbounded executor jobs.
    if _db_gate is None:return fn(*args)
    try:await asyncio.wait_for(_db_gate.acquire(),timeout=3)
    except asyncio.TimeoutError:raise HTTPException(503,'Database busy')
    gate=_db_gate
    try:future=asyncio.get_running_loop().run_in_executor(_worker,fn,*args)
    except BaseException:gate.release();raise
    def finished(f):
        gate.release()
        # A cancelled WebSocket may abandon its shielded DB job. Observe any
        # exception so it cannot produce an unhandled-future console warning.
        if not f.cancelled():f.exception()
    future.add_done_callback(finished)
    return await asyncio.shield(future)


def init_db():
    DB.parent.mkdir(parents=True, exist_ok=True)
    # SQLite backup API includes committed WAL data. Back up only once before schema changes.
    if DB.exists():
        with sqlite3.connect(DB) as original:
            if original.execute('PRAGMA user_version').fetchone()[0]<134 and original.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='incidents'").fetchone():
                backup=DB.with_name(DB.name+'.pre-0134.bak')
                if not backup.exists():
                    temporary=backup.with_suffix('.tmp')
                    with sqlite3.connect(temporary) as target:original.backup(target)
                    os.replace(temporary,backup)
    with db() as c:
        c.executescript('''
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, payload TEXT NOT NULL, status TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, incident TEXT NOT NULL, chat INTEGER NOT NULL, status TEXT NOT NULL, UNIQUE(incident,chat));
        CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY, chat INTEGER NOT NULL, text TEXT NOT NULL, keyboard TEXT);
        CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS management(id INTEGER PRIMARY KEY AUTOINCREMENT, incident TEXT NOT NULL, idx INTEGER NOT NULL, operation TEXT NOT NULL, percent INTEGER, status TEXT NOT NULL DEFAULT 'pending', result TEXT, created INTEGER NOT NULL, finished INTEGER);
        CREATE TABLE IF NOT EXISTS incident_chunks(incident TEXT NOT NULL, world TEXT NOT NULL, x INTEGER NOT NULL, z INTEGER NOT NULL, PRIMARY KEY(incident,x,z));
        CREATE INDEX IF NOT EXISTS incident_chunk_lookup ON incident_chunks(world,x,z);
        CREATE TABLE IF NOT EXISTS incident_times(incident TEXT PRIMARY KEY, created INTEGER, unlocked INTEGER);
        CREATE TABLE IF NOT EXISTS released_chunks(incident TEXT NOT NULL, idx INTEGER NOT NULL, PRIMARY KEY(incident,idx));
        CREATE TABLE IF NOT EXISTS cleanup_log(id TEXT PRIMARY KEY, payload TEXT NOT NULL, created INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS cleanup_created ON cleanup_log(created);
        CREATE TABLE IF NOT EXISTS archived_incidents(incident TEXT PRIMARY KEY);
        ''')
        for table,columns in {
            'outbox':{'due':'INTEGER NOT NULL DEFAULT 0','attempts':'INTEGER NOT NULL DEFAULT 0','dedup':'TEXT','edit_id':'INTEGER','created':'INTEGER NOT NULL DEFAULT 0','revision':'INTEGER NOT NULL DEFAULT 1','priority':'INTEGER NOT NULL DEFAULT 0','lease':'TEXT','lease_edit':'INTEGER','lease_until':'INTEGER NOT NULL DEFAULT 0','notice_epoch':'INTEGER NOT NULL DEFAULT 0'},
            'requests':{'updated':'INTEGER NOT NULL DEFAULT 0'},
            'management':{'expires':'INTEGER NOT NULL DEFAULT 0','sent':'INTEGER','generation':'INTEGER NOT NULL DEFAULT 1'},
            'incidents':{'unlock_expires':'INTEGER NOT NULL DEFAULT 0','generation':'INTEGER NOT NULL DEFAULT 1','unlock_sent':'INTEGER','button_revision':'INTEGER NOT NULL DEFAULT 1','wire_sequence':'INTEGER NOT NULL DEFAULT 0','wire_revision':'TEXT','notice_issue':'TEXT','notice_at':'INTEGER NOT NULL DEFAULT 0','notice_epoch':'INTEGER NOT NULL DEFAULT 0'},
        }.items():
            existing={r['name'] for r in c.execute('PRAGMA table_info('+table+')')}
            for col,definition in columns.items():
                if col not in existing:c.execute(f'ALTER TABLE {table} ADD COLUMN {col} {definition}')
        c.executescript('''
        CREATE INDEX IF NOT EXISTS management_pending ON management(status,expires,id);
        CREATE INDEX IF NOT EXISTS request_pending ON requests(incident,status);
        CREATE INDEX IF NOT EXISTS outbox_due ON outbox(due,id);
        CREATE UNIQUE INDEX IF NOT EXISTS outbox_dedup ON outbox(dedup) WHERE dedup IS NOT NULL;
        CREATE TABLE IF NOT EXISTS telegram_messages(key TEXT PRIMARY KEY, chat INTEGER NOT NULL, message_id INTEGER NOT NULL, updated INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS telegram_inbox(update_id INTEGER PRIMARY KEY, payload TEXT NOT NULL, received INTEGER NOT NULL, done INTEGER NOT NULL DEFAULT 0);
        CREATE INDEX IF NOT EXISTS inbox_pending ON telegram_inbox(done,update_id);
        CREATE TABLE IF NOT EXISTS rate_limits(key TEXT PRIMARY KEY, last INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS delivery_failures(id INTEGER PRIMARY KEY, reason TEXT, created INTEGER NOT NULL);
        ''')
        for col,definition in {'attempts':'INTEGER NOT NULL DEFAULT 0','last_error':'TEXT'}.items():
            if col not in {r['name'] for r in c.execute('PRAGMA table_info(telegram_inbox)')}:
                c.execute(f'ALTER TABLE telegram_inbox ADD COLUMN {col} {definition}')
        c.executescript("""
        CREATE TABLE IF NOT EXISTS notification_deferred(key TEXT PRIMARY KEY,chat INTEGER NOT NULL,text TEXT NOT NULL,keyboard TEXT,due INTEGER NOT NULL,created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS telegram_deadletter(update_id INTEGER PRIMARY KEY,payload TEXT NOT NULL,reason TEXT NOT NULL,created INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS deferred_due ON notification_deferred(due,created);
        CREATE INDEX IF NOT EXISTS incidents_status ON incidents(status,unlock_expires);
        CREATE INDEX IF NOT EXISTS incident_times_unlocked ON incident_times(unlocked);
        CREATE INDEX IF NOT EXISTS inbox_order ON telegram_inbox(done,attempts,update_id);
        CREATE INDEX IF NOT EXISTS outbox_ready ON outbox(lease,due,priority,id);
        CREATE TABLE IF NOT EXISTS callback_tokens(token TEXT PRIMARY KEY,action TEXT NOT NULL,revision INTEGER NOT NULL,incident TEXT NOT NULL,created INTEGER NOT NULL);
        """)
        for col,definition in {'failed_reason':'TEXT','edit_id':'INTEGER','retry_token':'TEXT','notice_epoch':'INTEGER NOT NULL DEFAULT 0'}.items():
            if col not in {r['name'] for r in c.execute('PRAGMA table_info(notification_deferred)')}:
                c.execute(f'ALTER TABLE notification_deferred ADD COLUMN {col} {definition}')
        # Legacy queued rows predate the diagnostic epoch. Do not let an old
        # success acknowledge an already unresolved marker during migration.
        c.execute('UPDATE incidents SET notice_epoch=1 WHERE notice_issue IS NOT NULL AND notice_epoch=0')
        c.execute('UPDATE notification_deferred SET retry_token=lower(hex(randomblob(16))) WHERE retry_token IS NULL')
        c.execute('CREATE UNIQUE INDEX IF NOT EXISTS deferred_retry_token ON notification_deferred(retry_token)')
        c.execute('CREATE INDEX IF NOT EXISTS telegram_message_target ON telegram_messages(chat,message_id,updated)')
        c.execute('CREATE TABLE IF NOT EXISTS retired_incidents(id TEXT PRIMARY KEY,sequence INTEGER NOT NULL,retired INTEGER NOT NULL)')
        c.execute('CREATE INDEX IF NOT EXISTS retired_time ON retired_incidents(retired)')
        c.execute('CREATE INDEX IF NOT EXISTS outbox_lease_until ON outbox(lease_until) WHERE lease IS NOT NULL')
        c.execute('CREATE INDEX IF NOT EXISTS deferred_ready ON notification_deferred(failed_reason,created)')
        c.execute('CREATE INDEX IF NOT EXISTS deferred_created ON notification_deferred(created,key)')
        c.execute('CREATE INDEX IF NOT EXISTS incident_notice_pending ON incidents(notice_at,id) WHERE notice_issue IS NOT NULL')
        c.execute('CREATE INDEX IF NOT EXISTS management_finished ON management(finished)')
        c.execute('CREATE INDEX IF NOT EXISTS management_incident_status ON management(incident,status)')
        c.execute('CREATE INDEX IF NOT EXISTS incident_retention ON incident_times(unlocked,incident)')
        c.execute('CREATE INDEX IF NOT EXISTS request_retention ON requests(status,updated)')
        c.execute('CREATE INDEX IF NOT EXISTS inbox_retention ON telegram_inbox(done,received)')
        c.execute('CREATE INDEX IF NOT EXISTS callback_created ON callback_tokens(created)')
        c.execute('CREATE INDEX IF NOT EXISTS callback_incident ON callback_tokens(incident)')
        c.execute('CREATE INDEX IF NOT EXISTS outbox_created ON outbox(created,id)')
        c.execute('CREATE INDEX IF NOT EXISTS delivery_failure_created ON delivery_failures(created)')
        c.execute('CREATE INDEX IF NOT EXISTS deadletter_created ON telegram_deadletter(created)')
        c.execute('CREATE INDEX IF NOT EXISTS rate_last ON rate_limits(last)')
        c.execute('CREATE INDEX IF NOT EXISTS messages_updated ON telegram_messages(updated)')
        c.execute('PRAGMA journal_size_limit=16777216')
        now=int(time.time())
        c.execute("UPDATE outbox SET created=? WHERE created=0",(now,))
        c.execute("UPDATE management SET expires=? WHERE status='pending' AND expires=0",(now+COMMAND_TTL,))
        c.execute("UPDATE incidents SET unlock_expires=? WHERE status='unlock_pending' AND unlock_expires=0",(now+COMMAND_TTL,))
        for row in c.execute('SELECT id,payload FROM incidents WHERE id NOT IN (SELECT incident FROM incident_chunks)').fetchall():
            item=Incident.model_validate_json(row['payload'])
            index_incident(c,item)
        # Old databases may lack timestamp/released rows for terminal incidents.
        c.execute("INSERT OR IGNORE INTO incident_times(incident,created,unlocked) SELECT id,?,CASE WHEN status='unlocked' THEN ? ELSE NULL END FROM incidents",(now,now))
        c.execute("UPDATE incident_times SET unlocked=? WHERE unlocked IS NULL AND incident IN (SELECT id FROM incidents WHERE status='unlocked')",(now,))
        for row in c.execute("SELECT id,payload FROM incidents WHERE status='unlocked' AND NOT EXISTS (SELECT 1 FROM released_chunks r WHERE r.incident=incidents.id)").fetchall():
            item=Incident.model_validate_json(row['payload']);c.executemany('INSERT OR IGNORE INTO released_chunks VALUES(?,?)',[(item.id,i) for i in range(len(item.chunks))])
        # Recover old leases through the same durable failure path as live leases.
        c.execute('UPDATE outbox SET lease_until=0 WHERE lease IS NOT NULL')
        recover_leases(c,now)
        c.execute("PRAGMA user_version=134")

def index_incident(c,item):
    c.executemany('INSERT OR IGNORE INTO incident_chunks VALUES(?,?,?,?)',[(item.id,item.world,k.x,k.z) for k in item.chunks])

def notice_epoch(c,key,chat):
    if chat==ADMIN_ID and key and key.startswith('incident:'):
        row=c.execute('SELECT notice_epoch FROM incidents WHERE id=?',(key[9:],)).fetchone()
        if row:return row[0]
    return 0

def _enqueue_notification(c,chat,text,payload,dedup,edit_id,due,now,priority,epoch=None):
    if epoch is None:epoch=notice_epoch(c,dedup,chat)
    if dedup:
        existing=c.execute('SELECT * FROM outbox WHERE dedup=?',(dedup,)).fetchone()
        if existing:
            if existing['text']==text and existing['keyboard']==payload and existing['notice_epoch']==epoch:return True
            # Preserve the first batching deadline. Actual edit cooldown is checked at dispatch.
            c.execute('UPDATE outbox SET text=?,keyboard=?,edit_id=COALESCE(?,edit_id),revision=revision+1,priority=MAX(priority,?),notice_epoch=?,due=MIN(due,?,created+?) WHERE id=?',(text,payload,edit_id,priority,epoch,due,MAX_NOTIFY_WAIT,existing['id']))
            return True
    if c.execute('SELECT 1 FROM outbox LIMIT 1 OFFSET ?',(MAX_OUTBOX-1,)).fetchone():
        if not priority:return False
        victim=c.execute('SELECT id FROM outbox WHERE priority=0 AND lease IS NULL ORDER BY id LIMIT 1').fetchone()
        if not victim:return False
        c.execute('DELETE FROM outbox WHERE id=?',(victim['id'],))
    c.execute('INSERT INTO outbox(chat,text,keyboard,dedup,edit_id,due,created,priority,notice_epoch) VALUES(?,?,?,?,?,?,?,?,?)',(chat,text,payload,dedup,edit_id,due,now,priority,epoch))
    return True

def compact_notice(c,key,text,reason,now,*,alert=True):
    # No extra unbounded queue: an incident is the authoritative report. For
    # other notices (including individual replies) retain an aggregate, not a
    # promise of exact delivery. Request and command outcomes remain in SQLite.
    ids=set(re.findall(r'ALM-[A-Z0-9-]{1,48}',key+' '+text))
    for ident in ids:
        c.execute("UPDATE incidents SET notice_issue=CASE WHEN notice_issue LIKE 'ambiguous%' THEN notice_issue ELSE ? END,notice_at=?,notice_epoch=notice_epoch+1 WHERE id=?",(reason[:160],now,ident))
    c.execute("INSERT INTO state(key,value) VALUES('notice_compacted','1') ON CONFLICT(key) DO UPDATE SET value=CAST(MIN(2147483647,CAST(value AS INTEGER)+1) AS TEXT)")
    if alert and key!='overflow:summary':
        c.execute("INSERT OR IGNORE INTO state(key,value) VALUES('notice_overflow_alert','pending')")
    warn_limited('notice-compact','Notification detail capacity reached or expired; inspect incident reports and compacted notice diagnostics')

def defer_notice(c,key,chat,text,payload,due,now,edit_id=None,failed=None,epoch=None):
    if epoch is None:epoch=notice_epoch(c,key,chat)
    exists=c.execute('SELECT 1 FROM notification_deferred WHERE key=?',(key,)).fetchone()
    if not exists and c.execute('SELECT 1 FROM notification_deferred LIMIT 1 OFFSET ?',(MAX_DEFERRED-1,)).fetchone():
        compact_notice(c,key,text,failed or 'queue capacity exceeded',int(time.time()))
        return False
    c.execute('''INSERT INTO notification_deferred(key,chat,text,keyboard,due,created,failed_reason,edit_id,retry_token,notice_epoch)
        VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET text=excluded.text,keyboard=excluded.keyboard,
        chat=excluded.chat,due=MIN(notification_deferred.due,excluded.due),
        failed_reason=excluded.failed_reason,edit_id=COALESCE(excluded.edit_id,notification_deferred.edit_id),notice_epoch=excluded.notice_epoch''',(key,chat,text,payload,due,now,failed,edit_id,uuid.uuid4().hex,epoch))
    return True

def notify(c, chat, text, keyboard=None, *, dedup=None, delay=0, category=None):
    target=getattr(_local,'edit_target',None)
    edit_id=target[1] if target and target[0]==chat else None
    if dedup is None and edit_id is not None:dedup=f'edit:{chat}:{edit_id}'
    priority=int(bool(dedup and dedup.startswith('incident:')) or category in ('request','completion','critical'))
    if category and SILENT_MODE and category not in NOTIFY_CATEGORIES:return
    now=int(time.time());text=text[:3900];payload=json.dumps(keyboard,ensure_ascii=False) if keyboard else None
    due=now+min(delay,MAX_NOTIFY_WAIT)
    if priority and not dedup:
        match=re.search(r'ALM-[A-Z0-9-]{1,48}',text);cycle=0
        if match:
            generation=c.execute('SELECT generation FROM incidents WHERE id=?',(match.group(),)).fetchone();cycle=generation[0] if generation else 0
        dedup='critical:'+hashlib.sha256(f'{chat}:{category}:{cycle}:{text}'.encode()).hexdigest()
    if dedup and dedup.startswith('incident:') and not getattr(_local,'recover_notice',False):
        marker=c.execute('SELECT notice_issue FROM incidents WHERE id=?',(dedup[9:],)).fetchone()
        if marker and marker[0] and marker[0].startswith('ambiguous') and not c.execute('SELECT 1 FROM outbox WHERE dedup=?',(dedup,)).fetchone():
            compact_notice(c,dedup,text,marker[0],now)
            return False
    if dedup:
        previous=c.execute('SELECT failed_reason FROM notification_deferred WHERE key=?',(dedup,)).fetchone()
        if previous and previous['failed_reason']:
            # Never silently retry a potentially accepted send. Preserve its newest content for admin recovery.
            return defer_notice(c,dedup,chat,text,payload,due,now,edit_id,previous['failed_reason'])
    if _enqueue_notification(c,chat,text,payload,dedup,edit_id,due,now,priority):
        if dedup:c.execute('DELETE FROM notification_deferred WHERE key=?',(dedup,))
        return True
    if priority:
        return defer_notice(c,dedup,chat,text,payload,due,now,edit_id)
    warn_limited('outbox-full','Telegram queue full; noncritical reply suppressed')
    return False

def refill_notifications(c):
    for r in c.execute('SELECT * FROM notification_deferred WHERE failed_reason IS NULL ORDER BY created LIMIT 32').fetchall():
        if not _enqueue_notification(c,r['chat'],r['text'],r['keyboard'],r['key'],r['edit_id'],r['due'],r['created'],1,r['notice_epoch']):break
        c.execute('DELETE FROM notification_deferred WHERE key=?',(r['key'],))
    # One digest per unresolved overflow episode; no polling or auto-retry of
    # ambiguous individual sends. An administrator can inspect/recover reports.
    alert=c.execute("SELECT value FROM state WHERE key='notice_overflow_alert'").fetchone()
    if alert and alert[0]=='pending' and (not SILENT_MODE or 'critical' in NOTIFY_CATEGORIES):
        now=int(time.time())
        last=c.execute("SELECT value FROM state WHERE key='notice_overflow_last'").fetchone()
        due=max(now,(int(last[0])+OVERFLOW_NOTICE_COOLDOWN) if last else now)
        if _enqueue_notification(c,ADMIN_ID,'⚠ Очередь уведомлений была переполнена или сокращена. Откройте недоставленные уведомления и отчёты инцидентов.',json.dumps(kb([('Недоставленные уведомления','failed:0')]),ensure_ascii=False),'overflow:summary',None,due,now,1):
            c.execute("UPDATE state SET value='announced' WHERE key='notice_overflow_alert'")

def hold_failed_notice(c,row,error):
    key=row['dedup'] or 'failed:'+str(row['id'])+':'+str(row['lease'])
    if row['priority'] or row['dedup']:
        defer_notice(c,key,row['chat'],row['text'],row['keyboard'],int(time.time()),row['created'],row['edit_id'],error,row['notice_epoch'])
    if not c.execute('SELECT 1 FROM delivery_failures WHERE id=?',(row['id'],)).fetchone() and c.execute('SELECT 1 FROM delivery_failures LIMIT 1 OFFSET 9999').fetchone():
        c.execute('DELETE FROM delivery_failures WHERE id=(SELECT id FROM delivery_failures ORDER BY created,id LIMIT 1)')
    c.execute('INSERT OR REPLACE INTO delivery_failures VALUES(?,?,?)',(row['id'],error[:160],int(time.time())))
    c.execute('DELETE FROM outbox WHERE id=?',(row['id'],))

def recover_leases(c,now):
    for row in c.execute('SELECT * FROM outbox WHERE lease IS NOT NULL AND lease_until<=? LIMIT 64',(now,)).fetchall():
        if row['lease_edit'] is not None:
            c.execute('UPDATE outbox SET lease=NULL,lease_edit=NULL,lease_until=0 WHERE id=?',(row['id'],))
        else:hold_failed_notice(c,row,'ambiguous delivery: expired lease')


def keys(incident):
    return kb([('🔓 Разблокировать и вернуть блоки',f'approve:{incident}'),('❌ Отказать',f'deny:{incident}')],[('📋 Открыть блокировку',f'open:{incident}')],[('🗂 Админ-меню','admin')])

MUTATING_ACTIONS={'approve','approveok','deny','rlok','ucok','rvok','re','p1','p2','p3','p4','yes'}
def kb(*rows):
    def button(text,data):
        parts=data.split(':');con=getattr(_local,'con',None)
        if con is not None and len(parts)>=2 and parts[0] in MUTATING_ACTIONS and ID_RE.fullmatch(parts[1]):
            row=con.execute('SELECT button_revision FROM incidents WHERE id=?',(parts[1],)).fetchone()
            if row:
                suffix=':v'+str(row[0]);signed=data+suffix
                if len(signed.encode())<=64:data=signed
                else:
                    token=hashlib.sha256((data+suffix).encode()).hexdigest()[:32]
                    con.execute('INSERT OR REPLACE INTO callback_tokens VALUES(?,?,?,?,?)',(token,data,row[0],parts[1],int(time.time())))
                    data='t:'+token
        return {'text':text,'callback_data':data}
    return {'inline_keyboard':[[button(text,data) for text,data in row] for row in rows]}

def check_callback_revision(data):
    with db() as c:
        if data.startswith('t:'):
            row=c.execute('SELECT * FROM callback_tokens WHERE token=?',(data[2:],)).fetchone()
            if not row or row['created']<int(time.time())-7*86400:return None
            data=row['action']+':v'+str(row['revision'])
        parts=data.split(':')
        if len(parts)<2 or parts[0] not in MUTATING_ACTIONS:return data
        if not ID_RE.fullmatch(parts[1]):return None
        revision=1
        if parts[-1].startswith('v') and parts[-1][1:].isdigit():revision=int(parts.pop()[1:])
        row=c.execute('SELECT button_revision FROM incidents WHERE id=?',(parts[1],)).fetchone()
        if not row or row[0]!=revision:return None
        return ':'.join(parts)

def fmt_time(value):
    return datetime.fromtimestamp(value,timezone.utc).strftime('%d.%m.%Y %H:%M UTC') if value else 'не записано'

def admin_menu(c):
    counts=dict(c.execute('SELECT status,COUNT(*) FROM incidents WHERE id NOT IN (SELECT incident FROM archived_incidents) GROUP BY status').fetchall())
    notify(c,ADMIN_ID,f'⚙ Админ-меню AntiLagMachine\nАктивные: {counts.get("locked",0)}\nОжидают Minecraft: {counts.get("unlock_pending",0)}\nРанее разблокированные: {counts.get("unlocked",0)}',kb([('🚨 Активные блокировки','hist:a:0')],[('🗂 Ранее разблокированные','hist:u:0')],[('📋 Все блокировки','hist:t:0')],[('🧹 Архив самоочистки до 0.13','clean:0')],[('⚠ Недоставленные уведомления','failed:0')],[('🗑 Очистить историю','clearhistory')]))

def rebuild_notice(c,ident):
    row,item=get_incident(c,ident)
    if not row or (SILENT_MODE and 'incident' not in NOTIFY_CATEGORIES):return False
    count=c.execute("SELECT COUNT(*) FROM requests WHERE incident=? AND status='pending'",(ident,)).fetchone()[0]
    text=f'Восстановленное уведомление: {ident}\nСтатус: {row["status"]}\nМир: {item.world}\n'+'\n'.join(coords(item,k) for k in item.chunks[:8])+f'\nОжидающие заявки: {count}'
    key='incident:'+ident
    c.execute('UPDATE notification_deferred SET failed_reason=NULL,due=? WHERE key=?',(int(time.time()),key))
    prior_target=getattr(_local,'edit_target',None)
    _local.edit_target=None;_local.recover_notice=True
    try:stored=notify(c,ADMIN_ID,text,keys(ident) if row['status']=='locked' and count else kb([('📋 Открыть отчёт','open:'+ident)]),dedup=key,category='incident')
    finally:_local.recover_notice=False;_local.edit_target=prior_target
    return bool(stored)

def failed_menu(c,page=0):
    page=max(0,min(page,100000))
    rows=c.execute('SELECT retry_token,key,text,failed_reason FROM notification_deferred WHERE failed_reason IS NOT NULL ORDER BY created DESC LIMIT 9 OFFSET ?',(page*8,)).fetchall()
    waiting=c.execute('SELECT COUNT(*) FROM notification_deferred WHERE failed_reason IS NULL').fetchone()[0]
    text=f'⚠ Недоставленные уведомления. В очереди: {waiting}. Повтор может создать дубликат, если Telegram принял исходный запрос. Для старых потерянных сообщений: /recover_notice ALM-ID (администратор).'
    buttons=[]
    for r in rows[:8]:
        token=r['retry_token']
        text+='\n\n'+r['text'][:250]+'\n'+r['failed_reason'][:100]
        buttons.append([('Повторить '+token[:8],'retry_notice:'+token)])
    nav=[]
    if page:nav.append(('◀',f'failed:{page-1}'))
    if len(rows)>8:nav.append(('▶',f'failed:{page+1}'))
    if nav:buttons.append(nav)
    compact=c.execute('SELECT COUNT(*) FROM incidents WHERE notice_issue IS NOT NULL').fetchone()[0]
    aggregate=c.execute("SELECT value FROM state WHERE key='notice_compacted'").fetchone()
    text+=f'\n\nСокращённые отчёты: {compact}. Сокращено записей за всё время: {aggregate[0] if aggregate else 0}.'
    buttons.append([('📋 Сокращённые отчёты','compact:0')])
    buttons.append([('🏠 Главное меню','admin')])
    notify(c,ADMIN_ID,text[:3900],kb(*buttons))

def compact_menu(c,page=0):
    page=max(0,min(page,100000))
    rows=c.execute('SELECT id,status,notice_issue,notice_at FROM incidents WHERE notice_issue IS NOT NULL ORDER BY notice_at DESC,id LIMIT 9 OFFSET ?',(page*8,)).fetchall()
    text='Сокращённые уведомления. Отчёт сохранён в инциденте. Ручная повторная отправка может создать дубликат.'
    buttons=[]
    for row in rows[:8]:
        text+=f'\n\n{row["id"]} · {row["status"]}\n{fmt_time(row["notice_at"])} — {row["notice_issue"]}'
        buttons.append([(row['id'],'open:'+row['id']),('Повторить','recover_compact:'+row['id'])])
    nav=[]
    if page:nav.append(('◀',f'compact:{page-1}'))
    if len(rows)>8:nav.append(('▶',f'compact:{page+1}'))
    if nav:buttons.append(nav)
    buttons.append([('Назад','failed:0')]);notify(c,ADMIN_ID,text,kb(*buttons))

def history(c,kind,page):
    page=max(0,min(page,100000)); filt={'a':"WHERE status IN ('locked','unlock_pending')",'u':"WHERE status='unlocked' AND id NOT IN (SELECT incident FROM archived_incidents)",'t':"WHERE id NOT IN (SELECT incident FROM archived_incidents)"}[kind]
    rows=c.execute(f'SELECT id,payload,status FROM incidents {filt} ORDER BY rowid DESC LIMIT 9 OFFSET ?',(page*8,)).fetchall()
    title={'a':'Активные блокировки','u':'Ранее разблокированные','t':'Все блокировки'}[kind]
    buttons=[]
    for r in rows[:8]:
        item=Incident.model_validate_json(r['payload']);buttons.append([(f'{item.id} | {item.world[:18]} | {len(item.chunks)} ч.',f'open:{item.id}')])
    nav=[]
    if page:nav.append(('◀',f'hist:{kind}:{page-1}'))
    if len(rows)>8:nav.append(('▶',f'hist:{kind}:{page+1}'))
    if nav:buttons.append(nav)
    buttons.append([('🏠 Главное меню','admin')]);notify(c,ADMIN_ID,f'{title} — стр. {page+1}'+('\nНет записей.' if not rows else ''),kb(*buttons))

def clear_history(c):
    # Keep incident IDs and pending operations for deduplication and future review.
    c.execute("INSERT OR IGNORE INTO archived_incidents SELECT id FROM incidents WHERE status='unlocked' AND NOT EXISTS (SELECT 1 FROM management WHERE management.incident=incidents.id AND management.status='pending')")
    c.execute('DELETE FROM cleanup_log')

def coords(item,chunk):
    for r in (item.load or {}).get('chunks',[]):
        if r.get('x')==chunk.x and r.get('z')==chunk.z:
            return f'X={r.get("block_x",chunk.x*16+8)}, Y={r.get("block_y","не записано")}, Z={r.get("block_z",chunk.z*16+8)}'
    return f'X={chunk.x*16+8}, Y=не записано, Z={chunk.z*16+8}'

def get_incident(c,id):
    if not ID_RE.fullmatch(id):return None,None
    row=c.execute('SELECT * FROM incidents WHERE id=?',(id,)).fetchone()
    return (row,Incident.model_validate_json(row['payload'])) if row else (None,None)

STATUS_NAMES={'locked':'Заблокировано','unlock_pending':'Восстановление / ожидание сервера','unlocked':'Разблокировано'}

def incident_menu(c,id):
    row,item=get_incident(c,id)
    if not row:notify(c,ADMIN_ID,'Блокировка не найдена.');return
    times=c.execute('SELECT * FROM incident_times WHERE incident=?',(id,)).fetchone()
    text=f'{id}\nМир: {item.world}\nСтатус: {STATUS_NAMES.get(row["status"],row["status"])}\nПричина: {item.reason}\nСоздана: {fmt_time(times["created"] if times else None)}\nРазблокирована: {fmt_time(times["unlocked"] if times else None)}\n\n{load_text(item)}\n\n{builder_lines(item,10)}'
    # Old incidents can have many chunks: paginate chunk selection separately.
    buttons=[[('📍 Выбрать отдельный чанк','cl:'+id+':0')]]
    if row['status']=='locked':
        if len(item.chunks)==1:buttons.extend([[('🔍 Осмотреть без запуска',f'rv:{id}:0')],[('🔒 Завершить осмотр',f're:{id}:0')]])
        buttons.append([('🔓 Вернуть блоки и разблокировать все',f'approve:{id}')])
    buttons.append([('🏠 Главное меню','admin')]);notify(c,ADMIN_ID,text[:3800],kb(*buttons))

def chunk_list(c,id,page):
    row,item=get_incident(c,id)
    if not row:return
    page=max(0,min(page,31));buttons=[]
    for idx in range(page*8,min(len(item.chunks),(page+1)*8)):
        k=item.chunks[idx];buttons.append([(f'Чанк {idx+1}: X {k.x}, Z {k.z}'+(' ✓' if c.execute('SELECT 1 FROM released_chunks WHERE incident=? AND idx=?',(id,idx)).fetchone() else ''),f'ch:{id}:{idx}')])
    nav=[]
    if page:nav.append(('◀',f'cl:{id}:{page-1}'))
    if (page+1)*8<len(item.chunks):nav.append(('▶',f'cl:{id}:{page+1}'))
    if nav:buttons.append(nav)
    buttons.append([('◀ К блокировке',f'open:{id}')]);notify(c,ADMIN_ID,f'{id}: выбери чанк.',kb(*buttons))

def chunk_menu(c,id,idx):
    row,item=get_incident(c,id)
    if not row or not 0<=idx<len(item.chunks):return
    k=item.chunks[idx];tag=f'{id}:{idx}';history_count=c.execute('SELECT COUNT(*) FROM incident_chunks WHERE world=? AND x=? AND z=?',(item.world,k.x,k.z)).fetchone()[0]
    released=bool(c.execute('SELECT 1 FROM released_chunks WHERE incident=? AND idx=?',(id,idx)).fetchone()) or row['status']=='unlocked'
    status='Разблокирован' if released else ('Ожидание восстановления' if row['status']=='unlock_pending' else 'Заблокирован')
    buttons=[[('📊 Текущая нагрузка и игроки',f'ins:{tag}')]]
    if row['status']=='locked' and not released:
        buttons.extend([[('🔓 Вернуть блоки и разблокировать',f'uc:{tag}')],[('🔍 Осмотреть без запуска',f'rv:{tag}')],[('🔒 Завершить осмотр',f're:{tag}')]])
    elif released:buttons.append([('🔒 Заблокировать снова',f'rl:{tag}')])
    buttons.extend([[('⚙ Настроить допустимую нагрузку',f'limits:{tag}')],[('🗂 История чанка',f'past:{tag}')],[('◀ К блокировке',f'open:{id}')],[('🏠 Главное меню','admin')]])
    notify(c,ADMIN_ID,f'{id} • чанк №{idx+1}\nСтатус: {status}\nМир: {item.world}\nКоординаты: {coords(item,k)}\nБлокировок в истории: {history_count}\nПричина: {item.reason}',kb(*buttons))

def limit_menu(c,id,idx):
    tag=f'{id}:{idx}'
    notify(c,ADMIN_ID,'Допустимая нагрузка чанка. Проценты изменяют пороги детекторов, а не производительность сервера. Общий лимит мобов задаётся конфигурацией Minecraft, отдельно от процента.',kb([('100% — стандартный',f'p1:{tag}')],[('150% — повышенный',f'p2:{tag}')],[('200% — высокий',f'p3:{tag}')],[('300% — максимальный',f'p4:{tag}')],[('✏ Указать свой процент',f'custom:{tag}')],[('♾ Исключить из автоблокировки',f'cf:{tag}')],[('◀ Назад',f'ch:{tag}')]))

def enqueue_manage(c,id,idx,operation,percent=None):
    row,item=get_incident(c,id)
    if not row or not 0<=idx<len(item.chunks):return 'Чанк не найден.'
    if row['status']=='unlock_pending':return 'Дождись подтверждения общей разблокировки.'
    if operation in ('review_start','review_end','unlock_chunk') and row['status']!='locked':return 'Действие доступно только для активной блокировки.'
    if operation=='relock' and row['status']=='locked' and not c.execute('SELECT 1 FROM released_chunks WHERE incident=? AND idx=?',(id,idx)).fetchone():return 'Чанк уже заблокирован.'
    if operation=='unlock_chunk' and c.execute('SELECT 1 FROM released_chunks WHERE incident=? AND idx=?',(id,idx)).fetchone():return 'Этот чанк уже разблокирован.'
    if operation=='policy' and (percent is None or (percent!=0 and not 100<=percent<=300)):return 'Допустимо 100–300% или исключение через кнопку.'
    pending=c.execute("SELECT 1 FROM management WHERE status='pending' AND incident=? AND idx=? AND expires>? LIMIT 1",(id,idx,int(time.time()))).fetchone()
    if pending:return 'Есть команда в ожидании Minecraft. Повтори после подтверждения.'
    if c.execute("SELECT COUNT(*) FROM management WHERE status='pending' AND expires>?",(int(time.time()),)).fetchone()[0]>=256:return 'Очередь управления заполнена.'
    c.execute('INSERT INTO management(incident,idx,operation,percent,created,expires,generation) VALUES(?,?,?,?,?,?,?)',(id,idx,operation,percent,int(time.time()),int(time.time())+COMMAND_TTL,row['generation']));_local.dirty=True
    return 'Команда отправлена в очередь. Ожидаем подтверждения Minecraft.'

def details_text(d):
    mode='постоянное исключение' if d['percent']==0 else f'{d["percent"]}% от обычных лимитов'
    lines=[f'Мир: {d["world"]}; чанк X={d["x"]}, Z={d["z"]}',f'Точка на поверхности: X={d["x"]*16+8}, Y={d.get("block_y","не записано")}, Z={d["z"]*16+8}',f'Режим: {mode}',f'Блокировка: {d.get("lock_id","нет")}',f'Измерено: {fmt_time(d.get("time"))}',f'Весь сервер: TPS {d["tps"]:.2f}, MSPT {d["mspt"]:.2f}',f'Чанк: {"загружен" if d["loaded"] else "не загружен (не загружаем принудительно)"}']
    names={'REDSTONE':'Редстоун','PISTONS':'Поршни','DISPENSERS':'Раздатчики','HOPPERS':'Перемещения через воронки','FLUIDS':'Жидкости','PHYSICS':'Физика','FALLING_ACTIVITY':'Падение блоков','EXPLOSIONS':'Взрывы','SPAWNS':'Появление сущностей','FALLING_BLOCKS':'Падающие блоки','COBWEB_FALLING':'Падающие блоки в паутине (часть общего числа)','ITEMS':'Предметы','EXPERIENCE':'Опыт','VEHICLES':'Транспорт','MOBS':'Мобы','ARMOR_STANDS':'Стойки','PROJECTILES':'Снаряды','PRIMED_TNT':'Активированный TNT','OTHER_ENTITIES':'Прочие сущности','HOPPER_DENSITY':'Воронки'}
    if d.get('review_active'):lines.append(f'🔍 Проверка активна; копий: {d.get("review_blocks",0)}. Редактирование: {INSPECTOR}.')
    if d.get('event_time'):lines.append(f'События за последнее зарегистрированное окно ({d.get("window_seconds")} с): '+fmt_time(d['event_time']));lines.extend(f'{names.get(k,k)}: {v}' for k,v in d.get('events',{}).items())
    else:lines.append('Нет свежего окна событий (при блокировке события не учитываются).')
    if d['loaded']:
        lines.append('Сущности и воронки сейчас:')
        if not d.get('entities_loaded'):lines.append('Сущности не загружены.')
        lines.extend(f'{names.get(k,k)}: {v}' for k,v in d.get('counts',{}).items());lines.append(f'Игроков: {d.get("players","не измерено")}')
        lines.append('Известные установщики сохранившихся блоков:');lines.extend(f'{b["name"]} — {b["blocks"]} бл.' for b in d.get('builders',[])[:30]);lines.append(f'Всего известных установщиков: {d.get("builder_count",0)}')
        if d.get('last_placement'):lines.append(f'Учтённые установки: {fmt_time(d.get("first_placement"))} — {fmt_time(d.get("last_placement"))}')
    if d.get('prevention_rates'):
        rate_names={'rate-piston-actions':'Поршни','rate-active-pistons':'Активные поршни','rate-redstone-updates':'Редстоун','rate-dispenser-actions':'Раздатчики','rate-hopper-transfers':'Воронки','rate-spawner-spawns':'Спавнеры'}
        lines.append('Превентивные счётчики (за 20 тиков, включая отменённые):')
        for k,v in d['prevention_rates'].items():
            if isinstance(v,list) and len(v)==2:lines.append(f'{rate_names.get(k,k)}: {v[0]} / {v[1]}')
    if d.get('hard_limits'):
        names2={'minecarts':'Вагонетки','boats':'Лодки','falling-blocks':'Падающие блоки','cobweb-falling':'В паутине','primed-tnt':'Активированный TNT','items':'Предметы','experience':'Сферы опыта','armor-stands':'Стойки','projectiles':'Снаряды','mobs':'Мобы','other-entities':'Прочие сущности','hoppers':'Воронки','spawners':'Спавнеры','pistons':'Поршни (снимок)','total-entities':'Всего сущностей без игроков'}
        lines.append('Жёсткие лимиты: '+('включены' if d.get('hard_limits_enabled') else 'отключены'))
        for k,v in d['hard_limits'].items():
            lines.append(f'{names2.get(k,k)}: {d.get("hard_counts",{}).get(k,"?")} / {v}')
        if 'spawners' not in d['hard_limits']:lines.append(f'Спавнеры: {d.get("hard_counts",{}).get("spawners","?")} / без лимита блоков')
        if d['percent']==0:lines.append('Постоянное исключение отключает автоблокировку, но не базовые жёсткие лимиты.')
    lines.append('MSPT/TPS относятся ко всему серверу; это не измерение времени тика отдельного чанка.')
    return '\n'.join(lines)[:3800]

def auth(authorization: str = Header(default='')):
    if not SECRET or not hmac.compare_digest(authorization.encode(), ('Bearer '+SECRET).encode()):
        raise HTTPException(401, 'Unauthorized')

class Chunk(BaseModel):
    x: int = Field(ge=-1875000,le=1875000)
    z: int = Field(ge=-1875000,le=1875000)

class Builder(BaseModel):
    uuid: str = Field(pattern=r'^[0-9a-fA-F-]{36}$')
    name: str = Field(min_length=1, max_length=32)
    blocks: int = Field(ge=1, le=1000000)

class Incident(BaseModel):
    id: str = Field(pattern=r'^ALM-[A-Z0-9-]{1,48}$')
    server: str = Field(min_length=1,max_length=128)
    world: str = Field(min_length=1, max_length=128)
    chunks: list[Chunk] = Field(min_length=1, max_length=256)
    reason: str = Field(default='Lag machine', max_length=300)
    status: str = 'locked'
    builders: list[Builder] = Field(default_factory=list, max_length=16384)
    unknown_blocks: int = Field(default=0, ge=0, le=1000000)
    report_scope: str = Field(default="observed", pattern=r"^(observed|chunk)$")
    mechanism_builders: list[Builder] = Field(default_factory=list, max_length=16384)
    load: dict | None = None
    @model_validator(mode='after')
    def validate_load(self):
        if self.load is None:return self
        rows=self.load.get('chunks',[])
        if not isinstance(rows,list) or len(rows)>256:raise ValueError('invalid load chunks')
        for row in rows:
            if not isinstance(row,dict) or type(row.get('x')) is not int or type(row.get('z')) is not int:raise ValueError('invalid load chunk')
            measurements=row.get('measurements',{})
            if not isinstance(measurements,dict) or len(measurements)>128:raise ValueError('invalid measurements')
            for m in measurements.values():
                if not isinstance(m,dict) or type(m.get('count')) is not int or type(m.get('limit')) is not int or m['count']<0 or m['limit']<1:raise ValueError('invalid measurement')
        return self

class Ack(BaseModel):
    id: str
    status: str
    restore_conflicts: int | None = Field(default=None,ge=0)

def load_text(item: Incident):
    d=item.load
    if not d:return 'Нагрузка при блокировке: данных нет (старая версия).'
    mspt=d.get('mspt');tps=d.get('tps');ratio=d.get('peak_ratio',0)
    if not isinstance(ratio,(int,float)):ratio=0
    level='низкая / в пределах лимитов' if ratio<0.8 else 'близко к лимиту' if ratio<=1 else 'повышенная' if ratio<2 else 'высокая' if ratio<3 else 'критическое превышение лимита'
    lines=['📊 Нагрузка на момент блокировки',f'Чанк: {level} (макс. {ratio*100:.0f}% от лимита).']
    if isinstance(mspt,(int,float)) and isinstance(tps,(int,float)):
        server_level='норма' if mspt<40 and tps>=19 else 'повышенная' if mspt<50 and tps>=18 else 'перегрузка' if mspt<100 and tps>=10 else 'сильная перегрузка'
        lines.append(f'Весь сервер: {server_level}; TPS {tps:.2f}/20; MSPT {mspt:.2f}/50 мс.')
    names={'minecarts':'Вагонетки','boats':'Лодки','falling-blocks':'Падающие блоки','cobweb-falling':'В паутине','primed-tnt':'TNT','items':'Предметы','experience':'Опыт','armor-stands':'Стойки','projectiles':'Снаряды','mobs':'Мобы','other-entities':'Прочие сущности','total-entities':'Всего сущностей','hoppers':'Воронки','event-REDSTONE':'Редстоун','event-PISTONS':'Поршни','event-DISPENSERS':'Раздатчики','event-PHYSICS':'Физика','event-FLUIDS':'Жидкости','event-HOPPERS':'Воронки (события)','rate-piston-actions':'Поршни / 20 тиков','rate-active-pistons':'Активные поршни / 20 тиков','rate-redstone-updates':'Редстоун / 20 тиков','rate-dispenser-actions':'Раздатчики / 20 тиков','rate-hopper-transfers':'Воронки / 20 тиков','rate-spawner-spawns':'Спавнеры / 20 тиков','spawners':'Спавнеры','pistons':'Поршни (снимок)'}
    for row in d.get('chunks',[])[:8]:
        measurements=row.get('measurements',{}); ranked=sorted(measurements.items(),key=lambda kv:kv[1].get('count',0)/max(1,kv[1].get('limit',1)),reverse=True)
        top=[f'{names.get(k,k)}: {v["count"]}/{v["limit"]}' for k,v in ranked if v.get('count',0)>0][:5]
        if top:lines.append(f'X={row.get("block_x",row["x"]*16+8)}, Y={row.get("block_y","не записано")}, Z={row.get("block_z",row["z"]*16+8)}: '+ '; '.join(top))
    if d.get('manual'):lines.append('Ручная блокировка: превышение не обязательно.')
    lines.append('Проценты — отношение к порогу детектора, не доля CPU.')
    return '\n'.join(lines)[:1500]

def builder_lines(item: Incident, limit=20):
    ordered=sorted(item.builders,key=lambda b:(-b.blocks,b.name.casefold()))
    lines=[f'{b.name} — {b.blocks} бл.' for b in ordered[:limit]]
    if len(ordered)>limit: lines.append(f'Ещё участников: {len(ordered)-limit}. Полный список: /report {item.id}')
    if not ordered: lines.append('Нет подтверждённых записей.')
    if item.report_scope == 'chunk':
        lines.append('Подсчёт: известные сохранившиеся блоки во всех заблокированных чанках.')
        if item.mechanism_builders:
            lines.append('Компоненты механизмов (включены в общий итог):')
            lines.extend(f'{b.name} — {b.blocks} бл.' for b in sorted(item.mechanism_builders,key=lambda b:-b.blocks)[:10])
        lines.append('Автор всех старых/неучтённых блоков неизвестен.')
    lines.append(f'Наблюдаемые компоненты без известного автора: {item.unknown_blocks} бл.')
    lines.append('Установка блока не доказывает умышленного нарушения.')
    return '\n'.join(lines)

async def telegram(client, method, data):
    global _next_telegram,_telegram_pause_until
    if _telegram_rate_lock is not None:
        async with _telegram_rate_lock:
            while (wait:=max(_next_telegram,_telegram_pause_until)-time.monotonic())>0:await asyncio.sleep(wait)
            _next_telegram=time.monotonic()+1/GLOBAL_RATE
    response = await client.post(f'https://api.telegram.org/bot{BOT_TOKEN}/{method}', json=data)
    result = response.json()
    if not result.get('ok'):
        if result.get('error_code',response.status_code)==429:
            _telegram_pause_until=max(_telegram_pause_until,time.monotonic()+max(1,result.get('parameters',{}).get('retry_after',1)))
        raise TelegramError(result.get('error_code', response.status_code),result.get('parameters',{}).get('retry_after',0),result.get('description',''))
    return result.get('result')

class TelegramError(Exception):
    def __init__(self, code, retry_after=0, description=''):
        self.code=code;self.retry_after=retry_after;self.description=description

def callback_logic(q):
    user = q.get('from', {})
    if user.get('id') != ADMIN_ID or q.get('message', {}).get('chat', {}).get('id') != ADMIN_ID:
        return 'Нет доступа'
    data=check_callback_revision(q.get('data',''))
    if data is None:return 'Кнопка устарела. Открой актуальный отчёт.'
    parts=data.split(':'); action=parts[0]
    if action in ('admin','hist','open','cl','ch','ins','p1','p2','p3','p4','cf','yes','custom','past','rl','rlok','rv','rvok','re','uc','ucok','clean','clog','clearhistory','clearok','limits','failed','retry_notice','compact','recover_compact'):
        reply='Готово.'
        try:
            with db() as c:
                c.execute('BEGIN IMMEDIATE')
                if action=='admin' and len(parts)==1:admin_menu(c)
                elif action=='failed' and len(parts)==2:failed_menu(c,int(parts[1]))
                elif action=='compact' and len(parts)==2:compact_menu(c,int(parts[1]))
                elif action=='recover_compact' and len(parts)==2:reply='Отчёт поставлен в очередь.' if rebuild_notice(c,parts[1]) else 'Нет места в очереди или отчёт не найден.'
                elif action=='retry_notice' and len(parts)==2:
                    c.execute('UPDATE notification_deferred SET failed_reason=NULL,due=? WHERE retry_token=? AND failed_reason IS NOT NULL',(int(time.time()),parts[1]));reply='Повтор поставлен в очередь.'
                elif action=='clearhistory' and len(parts)==1:notify(c,ADMIN_ID,'Очистить список завершённых блокировок и журнал самоочистки? Активные блокировки, команды, настройки и резервные копии останутся.',kb([('🗑 Подтвердить очистку','clearok')],[('Отмена','admin')]))
                elif action=='clearok' and len(parts)==1:clear_history(c);admin_menu(c)
                elif action=='hist' and len(parts)==3 and parts[1] in ('a','u','t'):history(c,parts[1],int(parts[2]))
                elif action=='open' and len(parts)==2:incident_menu(c,parts[1])
                elif action=='clean' and len(parts)==2:cleanup_history(c,int(parts[1]))
                elif action=='clog' and len(parts)==2:cleanup_details(c,parts[1])
                elif action=='cl' and len(parts)==3:chunk_list(c,parts[1],int(parts[2]))
                elif len(parts)==3:
                    id,idx=parts[1],int(parts[2]);row,item=get_incident(c,id)
                    if not row or not 0<=idx<len(item.chunks):reply='Чанк не найден.'
                    elif action=='ch':chunk_menu(c,id,idx)
                    elif action=='limits':limit_menu(c,id,idx)
                    elif action=='custom':notify(c,ADMIN_ID,f'Отправь команду /limit {id} {idx+1} 175, заменив 175 своим процентом от 100 до 300. Это повысит пороги детекторов, не производительность сервера.',kb([('◀ Назад',f'ch:{id}:{idx}')]))
                    elif action=='past':
                        k=item.chunks[idx];past=c.execute('SELECT i.id,i.status FROM incident_chunks ch JOIN incidents i ON i.id=ch.incident WHERE ch.world=? AND ch.x=? AND ch.z=? ORDER BY i.rowid DESC LIMIT 20',(item.world,k.x,k.z)).fetchall()
                        buttons=[[(f'{r["id"]}: {r["status"]}',f'open:{r["id"]}')] for r in past];buttons.append([('◀ Назад',f'ch:{id}:{idx}')]);notify(c,ADMIN_ID,'История этого чанка (последние 20 блокировок):',kb(*buttons))
                    elif action=='cf':notify(c,ADMIN_ID,'Подтверди: автоблокировка этого чанка будет отключена до ручной отмены. Это может позволить повторную перегрузку сервера.',kb([('Подтвердить исключение',f'yes:{id}:{idx}')],[('Отмена',f'ch:{id}:{idx}')]))
                    elif action=='rl':notify(c,ADMIN_ID,'Подтвердить повторную блокировку? Механизмы будут остановлены, сохранённые компоненты демонтированы. Чанк должен быть загружен.',kb([('🔒 Подтвердить',f'rlok:{id}:{idx}')],[('Отмена',f'ch:{id}:{idx}')]))
                    elif action=='rlok':reply=enqueue_manage(c,id,idx,'relock')
                    elif action=='uc':notify(c,ADMIN_ID,'Восстановить сохранённые блоки и снять защиту выбранного чанка? Занятые места не перезаписываются. Защита продолжит действовать и может снова заблокировать механизм.',kb([('Вернуть блоки и разблокировать',f'ucok:{id}:{idx}')],[('Отмена',f'ch:{id}:{idx}')]))
                    elif action=='ucok':reply=enqueue_manage(c,id,idx,'unlock_chunk')
                    elif action=='rv':notify(c,ADMIN_ID,f'Проверка активного чанка: сохранённые компоненты отображаются как копии, но не запускаются. Ломать может только {INSPECTOR} с правом alm.admin. По умолчанию 2 минуты.',kb([('🔍 Начать проверку',f'rvok:{id}:{idx}')],[('Отмена',f'ch:{id}:{idx}')]))
                    elif action=='rvok':reply=enqueue_manage(c,id,idx,'review_start')
                    elif action=='re':reply=enqueue_manage(c,id,idx,'review_end')
                    elif action=='ins':reply=enqueue_manage(c,id,idx,'inspect')
                    elif action in ('p1','p2','p3','p4','yes'):reply=enqueue_manage(c,id,idx,'policy',{'p1':100,'p2':150,'p3':200,'p4':300,'yes':0}[action])
                else:reply='Неизвестная команда.'
        except (ValueError,TypeError):reply='Некорректная команда.'
        return reply
    action, _, incident = data.partition(':')
    reply = 'Блокировка не найдена или уже обработана.'
    if ID_RE.fullmatch(incident) and action in ('approve','approveok','deny'):
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            row = c.execute('SELECT status FROM incidents WHERE id=?',(incident,)).fetchone()
            if row and row['status']=='locked':
                if action=='approve':
                    notify(c,ADMIN_ID,'Восстановить сохранённые блоки и разблокировать всю группу? Повторная перегрузка может вызвать новую блокировку. Занятые места не перезаписываются.',kb([('✅ Восстановить и разблокировать',f'approveok:{incident}')],[('Отмена',f'open:{incident}')]))
                    reply='Подтверди действие.'
                elif action=='approveok' and c.execute("SELECT 1 FROM management WHERE incident=? AND status='pending'",(incident,)).fetchone():
                    reply='Дождись подтверждения текущей команды Minecraft.'
                elif action=='approveok':
                    c.execute("UPDATE incidents SET status='unlock_pending',unlock_expires=?,unlock_sent=NULL,button_revision=button_revision+1 WHERE id=?",(int(time.time())+COMMAND_TTL,incident));_local.dirty=True
                    c.execute("UPDATE requests SET status='approved' WHERE incident=? AND status='pending'",(incident,))
                    reply = 'Ожидаем Minecraft.'
                else:
                    users = c.execute("SELECT chat FROM requests WHERE incident=? AND status='pending'",(incident,)).fetchall()
                    c.execute("UPDATE requests SET status='denied',updated=? WHERE incident=? AND status='pending'",(int(time.time()),incident))
                    for u in users: notify(c,u['chat'],f'{incident}: заявка отклонена. Чанки остаются закрытыми.')
                    reply = 'Заявки отклонены.' if users else 'Нет ожидающих заявок.'
    return reply

def message(m):
    chat=m.get('chat',{})
    if chat.get('type')!='private' or not isinstance(m.get('text'),str): return
    uid=chat['id']
    text=m['text'].strip()
    if uid==ADMIN_ID and text.startswith('/recover_notice '):
        ident=text.split(maxsplit=1)[1].strip().upper()
        if ID_RE.fullmatch(ident):
            with db() as c:rebuild_notice(c,ident)
        return
    if text.split(maxsplit=1)[0:1] in (['/start'],['/help']):
        with db() as c:
            if uid==ADMIN_ID:admin_menu(c)
            else:notify(c,uid,'Отправь ID с таблички, например ALM-0001. Администратор рассмотрит заявку. Проверка статуса: /status ALM-0001.')
        return
    if text=='/admin' and uid==ADMIN_ID:
        with db() as c:admin_menu(c)
        return
    if text.startswith('/cancel_unlock ') and uid==ADMIN_ID:
        id=text.split(maxsplit=1)[1].upper()
        with db() as c:
            cur=c.execute("UPDATE incidents SET status='locked',unlock_expires=0,unlock_sent=NULL,button_revision=button_revision+1 WHERE id=? AND status='unlock_pending' AND unlock_sent IS NULL",(id,))
            if cur.rowcount:c.execute("UPDATE requests SET status='pending' WHERE incident=? AND status='approved'",(id,))
            notify(c,uid,'Разблокировка отменена.' if cur.rowcount else 'Команда уже передана или отсутствует.')
        return
    if text.startswith('/cancel ') and uid==ADMIN_ID:
        with db() as c:
            try:n=int(text.split(maxsplit=1)[1]);cur=c.execute("UPDATE management SET status='cancelled',finished=? WHERE id=? AND status='pending' AND sent IS NULL",(int(time.time()),n));notify(c,uid,'Команда отменена.' if cur.rowcount else 'Команда уже отправлена или не найдена.');_local.dirty=True
            except ValueError:notify(c,uid,'Формат: /cancel номер_команды')
        return
    if text.startswith('/limit ') and uid==ADMIN_ID:
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            try:
                _,id,num,percent=text.split();percent=int(percent)
                reply=enqueue_manage(c,id.upper(),int(num)-1,'policy',percent) if 100<=percent<=300 else 'Порог от 100 до 300%.'
            except ValueError:reply='Формат: /limit ALM-ID номер_чанка процент (100–300).'
            notify(c,uid,reply)
        return
    if text.startswith('/request '): text=text.split(maxsplit=1)[1]
    if text.startswith('/report ') and uid==ADMIN_ID:
        incident=text.split(maxsplit=1)[1].upper()
        with db() as c:
            row=c.execute('SELECT payload FROM incidents WHERE id=?',(incident,)).fetchone()
            if not row: notify(c,uid,'Блокировка не найдена.'); return
            item=Incident.model_validate_json(row['payload'])
            lines=[f'{item.id} — известные установщики', f'Мир: {item.world}', 'Чанки X,Z: ' + '; '.join(f'{c.x},{c.z}' for c in item.chunks), 'Область: все заблокированные чанки' if item.report_scope=='chunk' else 'Область: наблюдаемые компоненты (старый отчёт)']
            lines.extend(f'{b.name} | {b.uuid} | {b.blocks} бл.' for b in sorted(item.builders,key=lambda b:-b.blocks))
            if item.report_scope=='chunk':
                lines.append('Компоненты механизмов (часть общего итога):')
                lines.extend(f'{b.name} | {b.uuid} | {b.blocks} бл.' for b in sorted(item.mechanism_builders,key=lambda b:-b.blocks))
            lines.append(f'Наблюдаемых компонентов без автора: {item.unknown_blocks}.')
            lines.append('Установка блока не доказывает умышленного нарушения.')
            # Keep each Telegram message comfortably below the API limit.
            page=''
            for line in lines:
                if len(page)+len(line)+1>3200:
                    notify(c,uid,page);page=''
                page+=line+'\n'
            if page: notify(c,uid,page)
        return
    if text.startswith('/status '):
        incident=text.split(maxsplit=1)[1].strip().upper()
        with db() as c:
            if not ID_RE.fullmatch(incident):return
            if uid!=ADMIN_ID and not rate_allowed(c,f'status-query:{uid}',10):return
            row=c.execute('SELECT status FROM incidents WHERE id=?',(incident,)).fetchone()
            if uid==ADMIN_ID:notify(c,uid,f'{incident}: {row["status"] if row else "не найден"}')
            elif not row:notify(c,uid,'Инцидент не найден или срок хранения истёк.')
            else:
                own=c.execute('SELECT status FROM requests WHERE incident=? AND chat=?',(incident,uid)).fetchone()
                states={'locked':'территория заблокирована','unlock_pending':'ожидает подтверждения Minecraft','unlocked':'территория разблокирована'}
                requests={'pending':'на рассмотрении','approved':'одобрена, ожидает Minecraft','denied':'отклонена','completed':'завершена','previous_cycle':'предыдущий цикл, можно подать новую заявку'}
                notify(c,uid,f'{incident}: {states.get(row[0],row[0])}.\nТвоя заявка: '+(requests.get(own[0],own[0]) if own else 'не подана')+'.')
        return
    incident=text.upper()
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        if not ID_RE.fullmatch(incident):
            if rate_allowed(c,f'invalid:{uid}',60):notify(c,uid,'Введи ID с таблички, например ALM-0001.')
            return
        row=c.execute('SELECT status FROM incidents WHERE id=?',(incident,)).fetchone()
        if not row:
            if rate_allowed(c,f'invalid:{uid}',60):notify(c,uid,'Блокировка не найдена. Проверь ID.')
            return
        if row['status']!='locked':
            if rate_allowed(c,f'status:{uid}:{incident}',REQUEST_COOLDOWN):notify(c,uid,'Территория уже разблокирована.' if row['status']=='unlocked' else 'Разблокировка уже ожидает подтверждения Minecraft.')
            return
        cur=c.execute("INSERT INTO requests(incident,chat,status,updated) VALUES(?,?,?,?) ON CONFLICT(incident,chat) DO UPDATE SET status='pending',updated=excluded.updated WHERE requests.status='previous_cycle' OR (requests.status='denied' AND requests.updated<=?)",(incident,uid,'pending',int(time.time()),int(time.time())-REQUEST_COOLDOWN))
        if not cur.rowcount:
            if rate_allowed(c,f'repeat:{uid}:{incident}',REQUEST_COOLDOWN):notify(c,uid,'Заявка на этот ID уже была отправлена.')
            return
        notify(c,uid,f'Заявка {incident} принята. Ожидай решения администратора.',category='request')
        count=c.execute("SELECT COUNT(*) FROM requests WHERE incident=? AND status='pending'",(incident,)).fetchone()[0]
        notify(c,ADMIN_ID,f'🔔 Заявки на разблокировку: {count}\nID: {incident}',keys(incident),dedup='incident:'+incident,delay=NOTIFY_COOLDOWN,category='request')

def rate_allowed(c,key,seconds):
    now=int(time.time());row=c.execute('SELECT last FROM rate_limits WHERE key=?',(key,)).fetchone()
    if row and now-row[0]<seconds:return False
    c.execute('INSERT OR REPLACE INTO rate_limits VALUES(?,?)',(key,now));return True

def ingest(update):
    with db() as c:
        if c.execute('SELECT 1 FROM telegram_inbox WHERE update_id=?',(update['update_id'],)).fetchone():return
        if c.execute('SELECT 1 FROM telegram_inbox WHERE done=0 LIMIT 1 OFFSET 1999').fetchone():raise HTTPException(503,'Inbox full')
        c.execute('INSERT INTO telegram_inbox(update_id,payload,received) VALUES(?,?,?)',(update['update_id'],json.dumps(update),int(time.time())))
        _local.dirty=True

def _process_update():
    with db() as c:
        row=c.execute('SELECT * FROM telegram_inbox WHERE done=0 ORDER BY attempts,update_id LIMIT 1').fetchone()
        if not row:return None
        _local.processing_update=row['update_id']
        u=json.loads(row['payload']);q=u.get('callback_query');m=u.get('message');answer=None
        # All handler changes and inbox completion commit in one transaction.
        if q:
            uid=q.get('from',{}).get('id');msg=q.get('message',{});chat=msg.get('chat',{}).get('id')
            if not rate_allowed(c,f'callback:{uid}',1):answer='Слишком быстро.'
            else:
                _local.edit_target=(chat,msg.get('message_id')) if chat==ADMIN_ID and isinstance(msg.get('message_id'),int) else None
                try:answer=callback_logic(q)
                finally:_local.edit_target=None
        elif m:
            uid=m.get('chat',{}).get('id')
            if rate_allowed(c,f'message:{uid}',2):message(m)
        c.execute('UPDATE telegram_inbox SET done=1 WHERE update_id=?',(row['update_id'],))
        _local.dirty=True
        return (q.get('id'),answer) if q else (None,None)

def next_update():
    _local.processing_update=None
    try:return _process_update()
    except (sqlite3.Error,OSError):raise  # storage failure is not a poison event
    except Exception as exc:
        uid=_local.processing_update
        if uid is None:raise
        with db() as c:
            row=c.execute('SELECT * FROM telegram_inbox WHERE update_id=?',(uid,)).fetchone()
            if row is None:return (None,None)
            n=row['attempts']+1;reason=type(exc).__name__
            c.execute('UPDATE telegram_inbox SET attempts=?,last_error=? WHERE update_id=?',(n,reason,uid))
            if n>=INBOX_ATTEMPTS:
                c.execute('INSERT OR REPLACE INTO telegram_deadletter VALUES(?,?,?,?)',(uid,row['payload'],reason,int(time.time())))
                c.execute('UPDATE telegram_inbox SET done=1 WHERE update_id=?',(uid,))
        warn_limited('inbox-poison','Telegram update failed; retry/deadletter: %s',type(exc).__name__)
        return (None,None)

async def updates_worker(client):
    active=set()
    async def answer(result):
        try:await asyncio.wait_for(telegram(client,'answerCallbackQuery',{'callback_query_id':result[0],'text':(result[1] or 'Готово')[:180]}),timeout=10)
        except Exception:pass
    try:
        while True:
            _in_wake.clear()
            try:result=await run_db(next_update)
            except Exception as e:
                warn_limited('inbox','Inbox processing failed: %s',type(e).__name__);await asyncio.sleep(5);continue
            if result is None:
                await _in_wake.wait();continue
            if result[0] and len(active)<8:
                task=asyncio.create_task(answer(result));active.add(task);task.add_done_callback(active.discard)
    finally:
        for task in active:task.cancel()
        await asyncio.gather(*active,return_exceptions=True)


def batch_new_incidents(c,now):
    if not MASS_BATCH_SECONDS:return
    rows=c.execute("""SELECT o.* FROM outbox o WHERE o.chat=? AND o.lease IS NULL AND o.edit_id IS NULL
        AND o.due<=? AND o.dedup LIKE 'incident:%' AND o.text LIKE '🚨 Появилась блокировка.%'
        AND NOT EXISTS(SELECT 1 FROM telegram_messages t WHERE t.key=o.dedup)
        ORDER BY o.created,o.id LIMIT 24""",(ADMIN_ID,now+MASS_BATCH_SECONDS)).fetchall()
    if len(rows)<MASS_THRESHOLD:return
    ids=[r['dedup'][9:] for r in rows]
    text=f'🚨 Новые блокировки: {len(ids)}.\n'+', '.join(ids)+'\nОткрой активные блокировки для полного отчёта.'
    keyboard=kb(*([[(i,'open:'+i)] for i in ids[:8]]+[[('Все активные блокировки','hist:a:0')]]))
    # Replace queued rows atomically. The digest itself is a durable critical notice.
    first=rows[0];key='mass:'+uuid.uuid4().hex
    c.execute('UPDATE outbox SET dedup=?,text=?,keyboard=?,revision=revision+1,priority=1 WHERE id=?',(key,text,json.dumps(keyboard,ensure_ascii=False),first['id']))
    c.executemany('DELETE FROM outbox WHERE id=?',[(r['id'],) for r in rows[1:]])

def next_delivery():
    with db() as c:
        now=int(time.time());recover_leases(c,now);refill_notifications(c);batch_new_incidents(c,now)
        row=c.execute('SELECT * FROM outbox WHERE lease IS NULL AND due<=? ORDER BY priority DESC,due,id LIMIT 1',(now,)).fetchone()
        if not row:
            due=c.execute('SELECT MIN(t) FROM (SELECT MIN(due) AS t FROM outbox WHERE lease IS NULL UNION ALL SELECT MIN(lease_until) FROM outbox WHERE lease IS NOT NULL)').fetchone()[0];return None,due
        d=dict(row)
        if d['dedup']:
            old=c.execute('SELECT message_id,updated FROM telegram_messages WHERE key=?',(d['dedup'],)).fetchone()
            if old:
                if not d['edit_id']:d['edit_id']=old['message_id']
                if d['dedup'].startswith('incident:') and old['updated']+NOTIFY_COOLDOWN>now:
                    c.execute('UPDATE outbox SET due=? WHERE id=?',(old['updated']+NOTIFY_COOLDOWN,d['id']))
                    return None,now
        if d['edit_id'] and d['dedup'] and d['dedup'].startswith('incident:'):
            updated=c.execute('SELECT MAX(updated) FROM telegram_messages WHERE chat=? AND message_id=?',(d['chat'],d['edit_id'])).fetchone()[0]
            if updated is not None and updated+NOTIFY_COOLDOWN>now:
                c.execute('UPDATE outbox SET due=? WHERE id=?',(updated+NOTIFY_COOLDOWN,d['id']));return None,now
        d['lease']=uuid.uuid4().hex
        c.execute('UPDATE outbox SET lease=?,lease_edit=?,lease_until=? WHERE id=?',(d['lease'],d['edit_id'],now+LEASE_SECONDS,d['id']))
        if d['dedup']=='overflow:summary':c.execute("INSERT OR REPLACE INTO state(key,value) VALUES('notice_overflow_last',?)",(str(now),))
        return d,None

def delivery_done(row,message_id=None,error=None,retry=0):
    with db() as c:
        current=c.execute('SELECT * FROM outbox WHERE id=? AND lease=?',(row['id'],row['lease'])).fetchone()
        if not current:return
        now=int(time.time())
        if error is None and (type(message_id) is not int or message_id<=0):error='ambiguous delivery: missing receipt'
        if error is None:
            if message_id and row['dedup']:c.execute('INSERT OR REPLACE INTO telegram_messages VALUES(?,?,?,?)',(row['dedup'],row['chat'],message_id,now))
            if current['revision']==row['revision']:
                c.execute('DELETE FROM outbox WHERE id=?',(row['id'],))
                # Only a confirmed, current admin incident message can resolve its diagnostic.
                # The epoch protects against a new compacted notice while this send was in flight.
                key=row['dedup'] or ''
                if message_id and row['chat']==ADMIN_ID and key.startswith('incident:'):
                    cleared=c.execute('UPDATE incidents SET notice_issue=NULL,notice_at=0 WHERE id=? AND notice_issue IS NOT NULL AND notice_epoch=?',(key[9:],row['notice_epoch'])).rowcount
                else:cleared=0
                if message_id and (cleared or key=='overflow:summary') and not c.execute('SELECT 1 FROM incidents WHERE notice_issue IS NOT NULL LIMIT 1').fetchone() and not c.execute("SELECT 1 FROM outbox WHERE dedup='overflow:summary'").fetchone() and not c.execute("SELECT 1 FROM notification_deferred WHERE key='overflow:summary'").fetchone():
                    c.execute("DELETE FROM state WHERE key='notice_overflow_alert'")
            else:c.execute('UPDATE outbox SET lease=NULL,lease_edit=NULL,lease_until=0,edit_id=?,attempts=0,due=? WHERE id=?',(message_id,now+(NOTIFY_COOLDOWN if row['dedup'] and row['dedup'].startswith('incident:') else 0),row['id']))
        elif error.startswith('ambiguous delivery') and not row['edit_id']:
            # Keep the CURRENT revision, not just the snapshot sent before the timeout.
            hold_failed_notice(c,current,error)
        elif current['revision']!=row['revision']:
            c.execute('UPDATE outbox SET lease=NULL,lease_edit=NULL,lease_until=0,attempts=0,due=? WHERE id=?',(now,row['id']))
        elif retry and row['attempts']+1<MAX_ATTEMPTS:
            c.execute('UPDATE outbox SET lease=NULL,lease_edit=NULL,lease_until=0,attempts=attempts+1,due=? WHERE id=?',(int(now+retry+1),row['id']))
        else:hold_failed_notice(c,current,error)


async def deliver_one(client,row):
    try:
        data={'chat_id':row['chat'],'text':row['text']}
        if row['keyboard']:data['reply_markup']=json.loads(row['keyboard'])
        if row['edit_id']:data['message_id']=row['edit_id'];data.setdefault('reply_markup',{'inline_keyboard':[]})
        result=await asyncio.wait_for(telegram(client,'editMessageText' if row['edit_id'] else 'sendMessage',data),timeout=LEASE_SECONDS-10)
        message_id=result.get('message_id') if isinstance(result,dict) else row['edit_id']
        if type(message_id) is not int or message_id<=0:raise httpx.NetworkError('Unconfirmed Telegram receipt')
        await run_db(delivery_done,row,message_id)
    except TelegramError as e:
        if row['edit_id'] and e.code==400 and 'message is not modified' in e.description.lower():await run_db(delivery_done,row,row['edit_id'])
        elif row['edit_id'] and e.code==400 and ('message to edit not found' in e.description.lower() or "message can't be edited" in e.description.lower()):
            def forget_edit():
                with db() as c:
                    if not c.execute('SELECT 1 FROM outbox WHERE id=? AND lease=?',(row['id'],row['lease'])).fetchone():return
                    c.execute('DELETE FROM telegram_messages WHERE key=?',(row['dedup'],));c.execute('UPDATE outbox SET lease=NULL,lease_edit=NULL,edit_id=NULL,due=? WHERE id=?',(int(time.time()),row['id']))
            await run_db(forget_edit)
        else:await run_db(delivery_done,row,None,f'Telegram {e.code}',max(e.retry_after,min(300,2**(row['attempts']+1))) if e.code==429 or e.code>=500 else 0)
    except (httpx.TimeoutException,httpx.NetworkError,asyncio.TimeoutError) as e:
        await run_db(delivery_done,row,None,'ambiguous delivery: '+type(e).__name__,min(300,2**(row['attempts']+1))+random.random() if row['edit_id'] else 0)
    except asyncio.CancelledError:raise
    except Exception as e:await run_db(delivery_done,row,None,type(e).__name__,min(300,2**(row['attempts']+1))+random.random())

async def delivery(client):
    active=set()
    try:
        while True:
            _out_wake.clear()
            for task in tuple(active):
                if task.done():active.remove(task);task.result()
            due=None
            while len(active)<DELIVERY_CONCURRENCY:
                row,due=await run_db(next_delivery)
                if not row:break
                task=asyncio.create_task(deliver_one(client,row));active.add(task)
                task.add_done_callback(lambda _:_out_wake.set())
            try:
                if len(active)>=DELIVERY_CONCURRENCY or due is None:await _out_wake.wait()
                else:await asyncio.wait_for(_out_wake.wait(),timeout=max(.1,due-time.time()))
            except asyncio.TimeoutError:pass
    finally:
        for task in active:task.cancel()
        await asyncio.gather(*active,return_exceptions=True)

def storage_metrics():
    global _storage_stats
    try:
        free=shutil.disk_usage(DB.parent).free
        size=DB.stat().st_size if DB.exists() else 0
        wal=DB.with_name(DB.name+'-wal');wal_size=wal.stat().st_size if wal.exists() else 0
        result={'free_bytes':free,'sqlite_bytes':size,'wal_bytes':wal_size,'warning':free<DISK_FREE_MIN or size>DB_WARN_BYTES or wal_size>WAL_WARN_BYTES}
        if result['warning']:warn_limited('disk-pressure','Storage pressure: free=%d MiB SQLite=%d MiB WAL=%d MiB',free//1048576,size//1048576,wal_size//1048576)
    except OSError as e:
        result={'warning':True,'error':type(e).__name__};warn_limited('disk-metrics','Cannot inspect SQLite storage: %s',type(e).__name__)
    _storage_stats=result
    return result

def delete_batch(c,table,where,args=(),order=None):
    # table and where are fixed internal expressions, not user input.
    ordering=' ORDER BY '+order if order else ''
    return c.execute(f'DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {where}{ordering} LIMIT ?)',(*args,HOUSEKEEPING_BATCH)).rowcount

def trim_batch(c,table,key,order,keep):
    excess=max(0,c.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]-keep)
    if not excess:return 0
    return c.execute(f'DELETE FROM {table} WHERE {key} IN (SELECT {key} FROM {table} ORDER BY {order},rowid LIMIT ?)',(min(HOUSEKEEPING_BATCH,excess),)).rowcount

def housekeeping():
    now=int(time.time());cut=now-HISTORY_DAYS*86400;batch=HOUSEKEEPING_BATCH
    storage_metrics()
    with db() as c:
        c.execute("UPDATE management SET status='expired',finished=? WHERE id IN (SELECT id FROM management WHERE status='pending' AND expires<? LIMIT ?)",(now,now,batch))
        expired=c.execute("SELECT id FROM incidents WHERE status='unlock_pending' AND unlock_expires<? LIMIT ?",(now,batch)).fetchall()
        for r in expired:
            c.execute("UPDATE requests SET status='pending',updated=? WHERE status='approved' AND incident=?",(now,r[0]))
            c.execute("UPDATE incidents SET status='locked',unlock_expires=0,unlock_sent=NULL,button_revision=button_revision+1 WHERE id=?",(r[0],))
        # Terminal incident is authoritative: stranded approvals/requests cannot
        # permanently pin it. Do not send outdated completion messages.
        c.execute("UPDATE requests SET status='completed',updated=? WHERE id IN (SELECT r.id FROM requests r JOIN incidents i ON i.id=r.incident WHERE i.status='unlocked' AND r.status IN ('pending','approved') LIMIT ?)",(now,batch))
        for table,where,args in (
            ('management','finished IS NOT NULL AND finished<?',(cut,)),
            ('requests',"status IN ('denied','completed','previous_cycle') AND updated<?",(cut,)),
            ('telegram_inbox','done=1 AND received<?',(cut,)),('rate_limits','last<?',(now-86400,)),
            ('delivery_failures','created<?',(cut,)),('telegram_deadletter','created<?',(cut,)),('callback_tokens','created<?',(now-7*86400,)),
            ('cleanup_log','created<?',(cut,)),('retired_incidents','retired<?',(now-HISTORY_DAYS*2*86400,))):delete_batch(c,table,where,args)
        for table,key,order,keep in (('delivery_failures','id','created',10000),('callback_tokens','token','created',20000),('telegram_deadletter','update_id','created',1000),('cleanup_log','id','created',10000),('retired_incidents','id','retired',MAX_HISTORY*2)):
            trim_batch(c,table,key,order,keep)
        # Reduce pre-0.13.3 oversized queues and old detailed failures gradually.
        # New keys cannot exceed MAX_DEFERRED even while migration drains old rows.
        # Old unleased hot notices also must not pin completed incidents forever.
        for r in c.execute('SELECT * FROM outbox WHERE lease IS NULL AND created>0 AND created<? ORDER BY created,id LIMIT ?',(now-NOTICE_DETAIL_DAYS*86400,batch)).fetchall():
            if r['priority']:compact_notice(c,r['dedup'] or '',r['text'],'detail retention expired',now)
            c.execute('DELETE FROM outbox WHERE id=?',(r['id'],))
        old=c.execute('SELECT * FROM notification_deferred WHERE created<? ORDER BY created,key LIMIT ?',(now-NOTICE_DETAIL_DAYS*86400,batch)).fetchall()
        if len(old)<batch:
            excess=max(0,c.execute('SELECT COUNT(*) FROM notification_deferred').fetchone()[0]-MAX_DEFERRED-len(old))
            if excess:
                old+=c.execute('SELECT * FROM notification_deferred WHERE created>=? ORDER BY created,key LIMIT ?',(now-NOTICE_DETAIL_DAYS*86400,min(batch-len(old),excess))).fetchall()
        for r in old:
            compact_notice(c,r['key'],r['text'],r['failed_reason'] or 'detail retention / queue capacity',now)
            c.execute('DELETE FROM notification_deferred WHERE key=?',(r['key'],))
        delete_batch(c,'telegram_messages',"updated<? AND key NOT LIKE 'incident:%' AND NOT EXISTS (SELECT 1 FROM outbox o WHERE o.dedup=telegram_messages.key) AND NOT EXISTS (SELECT 1 FROM notification_deferred d WHERE d.key=telegram_messages.key)",(cut,))
        # Lookup a single retention boundary instead of a large NOT IN/IN materialization.
        # Start from the retention index: ordinary JOIN could choose the incident
        # table first and sort all terminal rows before honoring LIMIT/OFFSET.
        boundary=c.execute("SELECT t.unlocked,t.incident FROM incident_times t INDEXED BY incident_retention CROSS JOIN incidents i ON i.id=t.incident WHERE i.status='unlocked' AND t.unlocked IS NOT NULL ORDER BY t.unlocked DESC,t.incident DESC LIMIT 1 OFFSET ?",(MAX_HISTORY,)).fetchone()
        bound_time,bound_id=(boundary[0],boundary[1]) if boundary else (0,'')
        rows=c.execute("""SELECT i.id,i.wire_sequence,t.unlocked FROM incident_times t INDEXED BY incident_retention CROSS JOIN incidents i ON t.incident=i.id
            WHERE t.unlocked IS NOT NULL AND t.unlocked<=? AND i.status='unlocked' AND (t.unlocked<? OR (t.unlocked,t.incident)<=(?,?))
            AND NOT EXISTS(SELECT 1 FROM management m WHERE m.incident=i.id AND m.status='pending')
            AND NOT EXISTS(SELECT 1 FROM requests r WHERE r.incident=i.id AND r.status IN ('pending','approved'))
            AND NOT EXISTS(SELECT 1 FROM outbox o WHERE o.dedup='incident:'||i.id)
            AND NOT EXISTS(SELECT 1 FROM notification_deferred d WHERE d.key='incident:'||i.id)
            AND (i.notice_issue IS NULL OR t.unlocked<?)
            ORDER BY t.unlocked,t.incident LIMIT ?""",(max(cut-1,bound_time),cut,bound_time,bound_id,cut,batch)).fetchall()
        for r in rows:
            ident=r['id']
            c.execute('INSERT OR REPLACE INTO retired_incidents VALUES(?,?,?)',(ident,r['wire_sequence'],now))
            for table in ('incident_chunks','incident_times','released_chunks','archived_incidents','requests','management','callback_tokens'):
                c.execute(f'DELETE FROM {table} WHERE incident=?',(ident,))
            c.execute('DELETE FROM telegram_messages WHERE key=?',('incident:'+ident,))
            c.execute('DELETE FROM incidents WHERE id=?',(ident,))
        for table in ('incident_chunks','incident_times','released_chunks','archived_incidents'):
            delete_batch(c,table,f'NOT EXISTS (SELECT 1 FROM incidents i WHERE i.id={table}.incident)')
        delete_batch(c,'telegram_messages',"key LIKE 'incident:%' AND NOT EXISTS(SELECT 1 FROM incidents i WHERE i.id=substr(telegram_messages.key,10)) AND NOT EXISTS(SELECT 1 FROM notification_deferred d WHERE d.key=telegram_messages.key) AND NOT EXISTS(SELECT 1 FROM outbox o WHERE o.dedup=telegram_messages.key)")
    # PASSIVE checkpoint never waits for readers. SQLite retains allocated pages
    # for reuse; no automatic VACUUM or hard DB-size cap that could reject locks.
    with db() as c:c.execute('PRAGMA wal_checkpoint(PASSIVE)').fetchone()
    storage_metrics()

async def maintenance():
    while True:
        await run_db(housekeeping);await asyncio.sleep(300)

async def supervise(name,factory):
    delay=1
    while True:
        try:
            _task_errors.pop(name,None)
            await factory()
            if name=='webhook' and _webhook_ok:return
            raise RuntimeError('Worker stopped')
        except asyncio.CancelledError:raise
        except Exception as e:
            _task_errors[name]=type(e).__name__;warn_limited(name,'Worker %s failed: %s',name,type(e).__name__)
            await asyncio.sleep(delay+random.random());delay=min(60,delay*2)


async def register_webhook(client):
    global _webhook_ok
    delay=2
    while not _webhook_ok:
        try:
            await telegram(client,'setWebhook',{'url':PUBLIC_URL+'/telegram/webhook','secret_token':WEBHOOK_SECRET,'allowed_updates':['message','callback_query'],'max_connections':8,'drop_pending_updates':False});_webhook_ok=True
        except Exception as e:
            warn_limited('webhook','Webhook registration failed: %s',type(e).__name__);await asyncio.sleep(delay+random.random());delay=min(300,delay*2)

@asynccontextmanager
async def lifespan(app):
    global _loop,_db_gate,_out_wake,_cmd_wake,_in_wake,_tasks,_webhook_ok,_worker,_telegram_rate_lock,_next_telegram,_telegram_pause_until
    if not BOT_TOKEN or ADMIN_ID<=0 or len(SECRET)<32:raise RuntimeError('Set BOT_TOKEN, ADMIN_ID and API_SECRET (at least 32 characters)')
    u=urlsplit(PUBLIC_URL)
    if u.scheme!='https' or not u.hostname or u.username or u.query or u.fragment or u.path not in ('','/') or not re.fullmatch(r'[A-Za-z0-9_-]{32,256}',WEBHOOK_SECRET):raise RuntimeError('Set PUBLIC_URL (HTTPS origin) and WEBHOOK_SECRET (32-256 URL-safe characters)')
    _worker=ThreadPoolExecutor(max_workers=1,thread_name_prefix='alm-db');_loop=asyncio.get_running_loop();_db_gate=asyncio.Semaphore(16);_out_wake=asyncio.Event();_cmd_wake=asyncio.Event();_in_wake=asyncio.Event();_webhook_ok=False
    _telegram_rate_lock=asyncio.Lock();_next_telegram=0;_telegram_pause_until=0
    configure_logs();await run_db(init_db)
    async with httpx.AsyncClient(timeout=20,limits=httpx.Limits(max_connections=8,max_keepalive_connections=4)) as client:
        _tasks={name:asyncio.create_task(supervise(name,fn)) for name,fn in {'webhook':lambda:register_webhook(client),'inbox':lambda:updates_worker(client),'delivery':lambda:delivery(client),'maintenance':maintenance}.items()}
        try:yield
        finally:
            for task in _tasks.values():task.cancel()
            await asyncio.gather(*_tasks.values(),return_exceptions=True)
            def close_db():
                if getattr(_local,'con',None):_local.con.close();_local.con=None
            await run_db(close_db)
            _loop=None;_db_gate=None;_worker.shutdown(wait=True,cancel_futures=True)

app=FastAPI(lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)

async def read_json(request):
    buf=bytearray()
    async for data in request.stream():
        if len(buf)+len(data)>MAX_BODY:raise HTTPException(413,'Request too large')
        buf.extend(data)
    try:return json.loads(buf)
    except (ValueError,RecursionError):raise HTTPException(400,'Invalid JSON')

@app.middleware('http')
async def limit_http(request,call_next):
    length=request.headers.get('content-length')
    if length is not None and (not length.isdigit() or int(length)>MAX_BODY):return JSONResponse({'detail':'Request too large'},status_code=413)
    # Old HTTP transport is deliberately disabled in production, including chunked requests.
    if request.url.path.startswith('/api/v1/'):return JSONResponse({'detail':'Use authenticated WebSocket v2'},status_code=410)
    return await call_next(request)

@app.post('/telegram/webhook')
async def webhook(request:Request):
    if not WEBHOOK_SECRET or not hmac.compare_digest(request.headers.get('x-telegram-bot-api-secret-token','').encode(),WEBHOOK_SECRET.encode()):raise HTTPException(401,'Unauthorized')
    u=await read_json(request)
    try:validate_tree(u)
    except (ValueError,TypeError,RecursionError):raise HTTPException(400,'Invalid structure')
    if not isinstance(u,dict) or type(u.get('update_id')) is not int or u['update_id']<0:raise HTTPException(400,'Invalid update')
    for key in ('message','callback_query'):
        if key in u and not isinstance(u[key],dict):raise HTTPException(400,'Invalid update')
    m=u.get('message');q=u.get('callback_query')
    if m and (not isinstance(m.get('chat'),dict) or type(m['chat'].get('id')) is not int or ('text' in m and not isinstance(m['text'],str))):raise HTTPException(400,'Invalid message')
    if q and (not isinstance(q.get('from'),dict) or type(q['from'].get('id')) is not int or not isinstance(q.get('id'),str) or not isinstance(q.get('data',''),str) or not isinstance(q.get('message',{}),dict) or not isinstance(q.get('message',{}).get('chat',{}),dict)):raise HTTPException(400,'Invalid callback')
    await run_db(ingest,u);return {'ok':True}

@app.get('/health')
async def health():
    def check():
        with db() as c:
            now=int(time.time());queued=c.execute('SELECT COUNT(*) FROM outbox').fetchone()[0]
            deferred=c.execute('SELECT COUNT(*) FROM notification_deferred').fetchone()[0]
            attention=c.execute('SELECT COUNT(*) FROM notification_deferred WHERE failed_reason IS NOT NULL').fetchone()[0]+c.execute('SELECT COUNT(*) FROM incidents WHERE notice_issue IS NOT NULL').fetchone()[0]
            failed=c.execute('SELECT COUNT(*) FROM delivery_failures').fetchone()[0]
            dead=c.execute('SELECT COUNT(*) FROM telegram_deadletter').fetchone()[0]
            oldest_in=c.execute('SELECT MIN(received) FROM telegram_inbox WHERE done=0').fetchone()[0]
            oldest_out=c.execute('SELECT MIN(due) FROM outbox WHERE due<=?',(now,)).fetchone()[0]
            return queued,deferred,failed,dead,attention,max(0,now-oldest_in) if oldest_in is not None else 0,max(0,now-oldest_out) if oldest_out is not None else 0
    try:queued,deferred,failed,dead,attention,in_age,out_age=await run_db(check);ok=True
    except Exception:ok=False;queued=deferred=failed=dead=attention=in_age=out_age=None
    tasks={k:(not t.done() or (k=='webhook' and _webhook_ok and not t.cancelled() and t.exception() is None)) for k,t in _tasks.items()}
    minecraft=_socket is not None and time.monotonic()-_last_heartbeat<150
    stale=bool(ok and (in_age>120 or out_age>max(180,NOTIFY_COOLDOWN*3)))
    good=ok and _webhook_ok and all(tasks.values()) and not _task_errors and minecraft and not stale and not _storage_stats.get('warning',False)
    return JSONResponse({'status':'ok' if good else 'degraded','database':ok,'webhook':_webhook_ok,'minecraft':minecraft,'tasks':tasks,'task_errors':dict(_task_errors),'queued':queued,'deferred_notifications':deferred,'failed_notifications':failed,'notifications_need_attention':attention,'deadletter':dead,'inbox_age_seconds':in_age,'overdue_notification_seconds':out_age,'queue_stale':stale,'storage':dict(_storage_stats)},status_code=200 if good else 503)

@app.post('/api/v1/incidents', dependencies=[Depends(auth)])
def add_incident(item: Incident):
    if item.server!=SERVER or item.status!='locked' or not ID_RE.fullmatch(item.id):
        raise HTTPException(400,'Invalid incident')
    payload=item.model_dump_json()
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        old=c.execute('SELECT * FROM incidents WHERE id=?',(item.id,)).fetchone()
        if old:
            if Incident.model_validate_json(old['payload']).model_dump()!=item.model_dump(): raise HTTPException(409,'ID already used')
            return {'id':item.id,'status':old['status']}
        c.execute('INSERT INTO incidents(id,payload,status) VALUES(?,?,?)',(item.id,payload,'locked'))
        index_incident(c,item)
        c.execute('INSERT OR IGNORE INTO incident_times(incident,created) VALUES(?,?)',(item.id,int(time.time())))
        points='\n'.join(coords(item,k) for k in item.chunks[:8])
        notify(c,ADMIN_ID,'🚨 Появилась блокировка. Проверь.\nID: '+item.id+'\nМир: '+item.world+'\n'+points,kb([('🔍 Проверить блокировку',f'open:{item.id}')]),dedup='incident:'+item.id,delay=MASS_BATCH_SECONDS,category='incident')
    return {'id':item.id,'status':'locked'}

class Cleanup(BaseModel):
    id: str = Field(pattern=r'^CL-[0-9a-f-]{36}$')
    server: str = Field(min_length=1,max_length=128)
    world: str = Field(min_length=1,max_length=128)
    x: int = Field(ge=-1875000,le=1875000)
    z: int = Field(ge=-1875000,le=1875000)
    block_y: int | None = None
    kind: str = Field(pattern=r'^(minecarts|falling-blocks|falling-spawn-prevented)$')
    removed: int = Field(ge=1,le=10000)
    time: int = Field(ge=0,le=4102444800)
    load: dict

@app.post('/api/v1/cleanup',dependencies=[Depends(auth)])
def cleanup(item:Cleanup):
    if item.server!=SERVER:raise HTTPException(403,'Unknown server')
    with db() as c:
        c.execute('INSERT OR IGNORE INTO cleanup_log VALUES(?,?,?)',(item.id,item.model_dump_json(),int(time.time())))
        
    return {'status':'ok'}

CLEAN_NAMES={'minecarts':'Вагонетки','falling-blocks':'Падающие блоки','falling-spawn-prevented':'Отменено появление падающего блока (пример)'}
def cleanup_history(c,page):
    page=max(0,min(page,1250));rows=c.execute('SELECT * FROM cleanup_log ORDER BY created DESC,rowid DESC LIMIT 9 OFFSET ?',(page*8,)).fetchall();buttons=[]
    for r in rows[:8]:
        d=Cleanup.model_validate_json(r['payload']);buttons.append([(f'{CLEAN_NAMES[d.kind]}: {d.removed} | {d.x}, {d.z}',f'clog:{d.id}')])
    nav=[]
    if page:nav.append(('◀',f'clean:{page-1}'))
    if len(rows)>8:nav.append(('▶',f'clean:{page+1}'))
    if nav:buttons.append(nav)
    buttons.append([('🏠 Главное меню','admin')]);notify(c,ADMIN_ID,'🧹 Тихая очистка (без блокировки)\n'+('Выбери запись для координат и нагрузки.' if rows else 'Записей пока нет.'),kb(*buttons))

def cleanup_details(c,id):
    r=c.execute('SELECT payload FROM cleanup_log WHERE id=?',(id,)).fetchone()
    if not r:notify(c,ADMIN_ID,'Запись не найдена.');return
    d=Cleanup.model_validate_json(r['payload']);pseudo=Incident(id='ALM-CLEAN',server=d.server,world=d.world,chunks=[Chunk(x=d.x,z=d.z)],load=d.load)
    text=f'🧹 {CLEAN_NAMES[d.kind]}: {d.removed}\nМир: {d.world}\nЧанк X={d.x}, Z={d.z}\nТочка на поверхности: X={d.x*16+8}, Y={d.block_y if d.block_y is not None else "не записано"}, Z={d.z*16+8}\nВремя: {fmt_time(d.time)}\nНагрузка ДО очистки:\n'+load_text(pseudo).replace('на момент блокировки','до очистки')
    notify(c,ADMIN_ID,text[:3800],kb([('◀ Журнал','clean:0')],[('🏠 Главное меню','admin')]))

@app.get('/api/v1/commands', dependencies=[Depends(auth)])
def commands(server: str):
    if server!=SERVER: raise HTTPException(403,'Unknown server')
    with db() as c:
        rows=c.execute("SELECT id,unlock_expires FROM incidents WHERE status='unlock_pending' AND unlock_expires>? ORDER BY id LIMIT 256",(int(time.time()),)).fetchall()
        pending=c.execute("SELECT * FROM management WHERE status='pending' AND expires>? ORDER BY id LIMIT 256",(int(time.time()),)).fetchall()
    result=[{'action':'unlock','id':r['id'],'expires':r['unlock_expires']} for r in rows]
    for r in pending:result.append({'action':'manage','command_id':r['id'],'id':r['incident'],'index':r['idx'],'operation':r['operation'],'percent':r['percent'],'expires':r['expires']})
    return {'commands':result}

@app.post('/api/v1/ack', dependencies=[Depends(auth)])
def ack(item: Ack):
    if item.status!='unlocked': raise HTTPException(400,'Invalid status')
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        row=c.execute('SELECT status FROM incidents WHERE id=?',(item.id,)).fetchone()
        if not row: raise HTTPException(404,'Unknown incident')
        if row['status']=='unlocked': return {'status':'unlocked'}
        # Minecraft is authoritative; local /alm unlock is valid even without bot approval.
        c.execute("UPDATE incidents SET status='unlocked',unlock_expires=0,unlock_sent=NULL,button_revision=button_revision+1 WHERE id=?",(item.id,))
        inc=Incident.model_validate_json(c.execute('SELECT payload FROM incidents WHERE id=?',(item.id,)).fetchone()[0]);c.executemany('INSERT OR IGNORE INTO released_chunks VALUES(?,?)',[(item.id,idx) for idx in range(len(inc.chunks))])
        c.execute('INSERT INTO incident_times(incident,unlocked) VALUES(?,?) ON CONFLICT(incident) DO UPDATE SET unlocked=excluded.unlocked',(item.id,int(time.time())))
        users=c.execute('SELECT chat FROM requests WHERE incident=? AND status IN ("pending","approved")',(item.id,)).fetchall()
        for u in users: notify(c,u['chat'],f'✅ {item.id}: территория разблокирована.',category='completion')
        c.execute("UPDATE requests SET status='completed',updated=? WHERE incident=? AND status IN ('pending','approved')",(int(time.time()),item.id))
        notify(c,ADMIN_ID,f'✅ {item.id}: Minecraft подтвердил разблокировку.'+(f'\nПропущено конфликтующих блоков: {item.restore_conflicts}. Резервная копия сохранена.' if item.restore_conflicts else ''),dedup='incident:'+item.id,category='completion')
    return {'status':'unlocked'}

class ManagementAck(BaseModel):
    command_id:int=Field(gt=0)
    status:str=Field(pattern=r'^(ok|error)$')
    details:dict|None=None
    error:str|None=None
    all_released:bool=False

@app.post('/api/v1/management/ack',dependencies=[Depends(auth)])
def management_ack(item:ManagementAck):
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        command=c.execute('SELECT * FROM management WHERE id=?',(item.command_id,)).fetchone()
        if not command:return {'status':'ok'} # an old durable receipt after retention
        if command['status'] not in ('pending','expired'):return {'status':'ok'}
        row,inc=get_incident(c,command['incident']);idx=command['idx'];id=command['incident']
        if not row or command['generation']!=row['generation']:
            c.execute("UPDATE management SET status='cancelled',finished=? WHERE id=?",(int(time.time()),item.command_id));return {'status':'ok'}
        if item.status=='ok':
            d=item.details or {};k=inc.chunks[idx]
            if d.get('world')!=inc.world or d.get('x')!=k.x or d.get('z')!=k.z or (command['operation']=='policy' and d.get('percent')!=command['percent']):raise HTTPException(400,'Wrong chunk or policy')
            try:text=details_text(d)
            except (KeyError,ValueError,TypeError,OverflowError):raise HTTPException(400,'Invalid details')
            if command['operation']!='inspect':c.execute('UPDATE incidents SET button_revision=button_revision+1 WHERE id=?',(id,))
            result='✅ Minecraft подтвердил.\n'+text
            if command['operation']=='unlock_chunk':
                if d.get('lock_id')==id:raise HTTPException(400,'Chunk still locked')
                c.execute('INSERT OR IGNORE INTO released_chunks VALUES(?,?)',(id,idx))
                result='✅ Выбранный чанк разблокирован.\n'+text
                if d.get('restore_conflicts'):result+=f'\nНе восстановлено из-за конфликтов: {d["restore_conflicts"]}. Резервная копия сохранена.'
                if item.all_released:
                    c.executemany('INSERT OR IGNORE INTO released_chunks VALUES(?,?)',[(id,n) for n in range(len(inc.chunks))])
                    c.execute("UPDATE incidents SET status='unlocked',unlock_expires=0,unlock_sent=NULL,button_revision=button_revision+1 WHERE id=?",(id,))
                    c.execute('INSERT INTO incident_times(incident,unlocked) VALUES(?,?) ON CONFLICT(incident) DO UPDATE SET unlocked=excluded.unlocked',(id,int(time.time())))
                    for u in c.execute('SELECT chat FROM requests WHERE incident=? AND status IN ("pending","approved")',(id,)).fetchall():notify(c,u['chat'],f'✅ {id}: территория разблокирована.',category='completion')
                    c.execute("UPDATE requests SET status='completed',updated=? WHERE incident=? AND status IN ('pending','approved')",(int(time.time()),id))
            if command['operation']=='review_start':result='🔍 Проверка началась. Карантин активен.\n'+result
            if command['operation']=='review_end':result='🔒 Проверка завершена. Карантин активен.\n'+result
            if command['operation']=='policy' and row['status']=='locked':result+='\nПорог изменён. Текущая блокировка остаётся; снимите её отдельной кнопкой.'
        else:result='❌ Minecraft не применил команду: '+(item.error or 'неизвестная ошибка')[:200]
        c.execute('UPDATE management SET status=?,result=?,finished=? WHERE id=?',(item.status,item.model_dump_json(),int(time.time()),item.command_id))
        notify(c,ADMIN_ID,result[:3900],kb([('📍 Управление чанком',f'ch:{id}:{idx}')],[('🏠 Главное меню','admin')]),dedup='incident:'+id,category='completion')
    return {'status':'ok'}

def apply_state(frame):
    item=Incident.model_validate(frame['payload']);state=frame.get('state');released=frame.get('released',[])
    if item.server!=SERVER or state not in ('locked','unlocked','acked') or not isinstance(released,list) or any(type(x) is not int or not 0<=x<len(item.chunks) for x in released):raise HTTPException(400,'Invalid state')
    with db() as c:
        old=c.execute('SELECT status,payload,wire_sequence,wire_revision FROM incidents WHERE id=?',(item.id,)).fetchone();now=int(time.time())
        seq=frame.get('sequence',0);revision=frame.get('revision','');closed=frame.get('completed_at',0)
        if type(seq) is not int or not 0<=seq<2**63 or type(closed) is not int or not 0<=closed<=now+86400 or not isinstance(revision,str) or len(revision)>128:raise HTTPException(400,'Invalid sequence')
        if old and old['wire_sequence']>0:
            if seq<old['wire_sequence']:return item.id
            if seq==old['wire_sequence']:
                if revision!=old['wire_revision']:raise HTTPException(409,'Conflicting state sequence')
                return item.id
        if old is None:
            retired=c.execute('SELECT sequence FROM retired_incidents WHERE id=?',(item.id,)).fetchone()
            if retired and seq<=retired[0]:return item.id
            if state!='locked' and closed and closed<now-HISTORY_DAYS*86400:return item.id
            if retired:c.execute('DELETE FROM retired_incidents WHERE id=?',(item.id,))
        if old is None:
            if state=='locked':add_incident(item)
            else:
                c.execute('INSERT INTO incidents(id,payload,status,unlock_expires) VALUES(?,?,?,?)',(item.id,item.model_dump_json(),'unlocked',0))
                index_incident(c,item)
                c.execute('INSERT INTO incident_times(incident,created,unlocked) VALUES(?,?,?)',(item.id,closed or now,closed or now))
                c.executemany('INSERT OR IGNORE INTO released_chunks VALUES(?,?)',[(item.id,i) for i in range(len(item.chunks))])
        else:
            prior=Incident.model_validate_json(old['payload'])
            if prior.world!=item.world or prior.chunks!=item.chunks:raise HTTPException(409,'ID already used')
            if state=='locked' and old['status']=='unlocked':
                c.execute("UPDATE incidents SET status='locked',payload=?,generation=generation+1,button_revision=button_revision+1,unlock_expires=0,unlock_sent=NULL WHERE id=?",(item.model_dump_json(),item.id))
                c.execute('DELETE FROM archived_incidents WHERE incident=?',(item.id,))
                # Preserve request rows for history; completed/denied users may request again.
                c.execute("UPDATE requests SET status='previous_cycle',updated=? WHERE incident=?",(now,item.id))
                c.execute('UPDATE incident_times SET created=?,unlocked=NULL WHERE incident=?',(now,item.id))
                c.execute('INSERT OR IGNORE INTO incident_times(incident,created) VALUES(?,?)',(item.id,now))
                c.execute("UPDATE management SET status='cancelled',finished=? WHERE incident=? AND status='pending'",(now,item.id))
                points='\n'.join(coords(item,k) for k in item.chunks[:8])
                notify(c,ADMIN_ID,'🚨 Повторная блокировка. Проверь.\nID: '+item.id+'\nМир: '+item.world+'\n'+points,kb([('🔍 Проверить блокировку',f'open:{item.id}')]),dedup='incident:'+item.id,category='incident')
            elif old['payload']!=item.model_dump_json():c.execute('UPDATE incidents SET payload=? WHERE id=?',(item.model_dump_json(),item.id))
        if state!='locked':
            ack(Ack(id=item.id,status='unlocked',restore_conflicts=frame.get('restore_conflicts',0)))
            if closed and old and old['status']!='unlocked':c.execute('UPDATE incident_times SET unlocked=? WHERE incident=?',(closed,item.id))
        else:
            before={r[0] for r in c.execute('SELECT idx FROM released_chunks WHERE incident=?',(item.id,))}
            if before!=set(released):c.execute('UPDATE incidents SET button_revision=button_revision+1 WHERE id=?',(item.id,))
            c.execute('DELETE FROM released_chunks WHERE incident=?',(item.id,))
            c.executemany('INSERT INTO released_chunks VALUES(?,?)',[(item.id,i) for i in set(released)])
        if seq:c.execute('UPDATE incidents SET wire_sequence=?,wire_revision=? WHERE id=?',(seq,revision,item.id))
    return item.id

def validate_tree(value,depth=0,budget=None):
    if budget is None:budget=[0]
    budget[0]+=1
    if depth>16 or budget[0]>100000:raise ValueError('JSON structure too large')
    if isinstance(value,dict):
        if len(value)>256:raise ValueError('Too many keys')
        for k,v in value.items():
            if len(k)>128:raise ValueError('Key too long')
            validate_tree(v,depth+1,budget)
    elif isinstance(value,list):
        if len(value)>16384:raise ValueError('Array too long')
        for v in value:validate_tree(v,depth+1,budget)
    elif isinstance(value,str) and len(value)>65536:raise ValueError('String too long')
    elif isinstance(value,float) and not __import__('math').isfinite(value):raise ValueError('Non-finite number')

@app.websocket('/api/v2/ws')
async def minecraft_socket(ws:WebSocket):
    global _socket,_last_heartbeat
    if not SECRET or not hmac.compare_digest(ws.headers.get('authorization','').encode(),('Bearer '+SECRET).encode()) or ws.query_params.get('server')!=SERVER:
        await ws.close(code=1008);return
    await ws.accept();previous=_socket;_socket=ws;_last_heartbeat=time.monotonic();_cmd_wake.set();send_lock=asyncio.Lock();sent={};received={}
    if previous is not None:
        try:await asyncio.wait_for(previous.close(code=1012),timeout=2)
        except Exception:pass
    async def send(value):
        async with send_lock:
            if _socket is not ws:raise WebSocketDisconnect(1012)
            await asyncio.wait_for(ws.send_json(value),timeout=10)
    async def socket_db(fn,*args):
        # Check again inside the serialized DB worker, after waiting for admission.
        # A job already executing is ordered before subsequent DB jobs.
        def fenced():
            if _socket is not ws:raise HTTPException(409,'Superseded connection')
            return fn(*args)
        return await run_db(fenced)
    async def push():
        while True:
            if sent:
                try:await asyncio.wait_for(_cmd_wake.wait(),timeout=COMMAND_RETRY)
                except asyncio.TimeoutError:pass
            else:await _cmd_wake.wait()
            if _socket is not ws:return
            _cmd_wake.clear()
            items=(await socket_db(commands,SERVER))['commands']
            keys={(i['action'],i.get('command_id',i['id']),i.get('expires')) for i in items}
            for key in list(sent):
                if key not in keys:sent.pop(key,None);received.pop(key,None)
            for item in items:
                key=(item['action'],item.get('command_id',item['id']),item.get('expires'))
                now=time.monotonic()
                if key in sent and now-sent[key]<(max(COMMAND_RETRY,60) if key in received else COMMAND_RETRY):continue
                if len(sent)>=4096:raise RuntimeError('Reconnect to renew command window')
                if item['action']=='manage':
                    def mark_sent():
                        with db() as c:
                            cur=c.execute("UPDATE management SET sent=COALESCE(sent,?) WHERE id=? AND status='pending' AND expires>?",(int(time.time()),item['command_id'],int(time.time())))
                            return bool(cur.rowcount)
                    if not await socket_db(mark_sent):continue
                else:
                    def mark_unlock_sent():
                        with db() as c:
                            return bool(c.execute("UPDATE incidents SET unlock_sent=COALESCE(unlock_sent,?) WHERE id=? AND status='unlock_pending' AND unlock_expires=?",(int(time.time()),item['id'],item['expires'])).rowcount)
                    if not await socket_db(mark_unlock_sent):continue
                await send({'type':'command','payload':item});sent[key]=time.monotonic()
    async def receive():
        global _last_heartbeat
        await send({'type':'ready','protocol':2})
        while True:
            try:raw=await asyncio.wait_for(ws.receive_text(),timeout=150)
            except asyncio.TimeoutError:return
            if _socket is not ws:return
            if len(raw.encode())>MAX_BODY:await ws.close(code=1009);return
            frame=None
            try:
                frame=json.loads(raw);validate_tree(frame)
                if not isinstance(frame,dict):raise ValueError('Invalid frame')
                kind=frame.get('type')
                if kind=='heartbeat':_last_heartbeat=time.monotonic();await send({'type':'heartbeat'});continue
                if kind=='state':key=await socket_db(apply_state,frame);await send({'type':'state_ack','id':key,'state':frame['state'],'revision':frame.get('revision','')})
                elif kind=='command_received':
                    data=frame['payload'];key=(data['action'],data.get('command_id',data['id']),data.get('expires'))
                    if key in sent:received[key]=time.monotonic()
                elif kind=='management_ack':
                    data=ManagementAck.model_validate(frame['payload']);await socket_db(management_ack,data);await send({'type':'management_ack','command_id':data.command_id})
                else:raise ValueError('Unsupported frame')
                _last_heartbeat=time.monotonic()
            except (ValueError,TypeError,KeyError,HTTPException,RecursionError) as e:
                if isinstance(e,HTTPException) and e.status_code>=500:
                    warn_limited('ws-db','Temporary database error; event remains unacknowledged');continue
                warn_limited('bad-ws','Invalid Minecraft event: %s',type(e).__name__)
                bad=frame if isinstance(locals().get('frame'),dict) else {}
                payload=bad.get('payload') if isinstance(bad.get('payload'),dict) else {}
                await send({'type':'event_error','id':str(payload.get('id',''))[:64],'revision':str(bad.get('revision',''))[:64],'command_id':payload.get('command_id') if type(payload.get('command_id')) is int else None})
    jobs=[asyncio.create_task(receive()),asyncio.create_task(push())]
    try:
        done,_=await asyncio.wait(jobs,return_when=asyncio.FIRST_COMPLETED)
        for job in done:
            try:job.result()
            except (WebSocketDisconnect,asyncio.CancelledError):pass
            except Exception as e:warn_limited('ws-end','WebSocket ended: %s',type(e).__name__)
    except asyncio.CancelledError:
        pass
    finally:
        if _socket is ws:_socket=None
        for job in jobs:job.cancel()
        try:await asyncio.gather(*jobs,return_exceptions=True)
        except asyncio.CancelledError:pass
        try:await ws.close()
        except (Exception,asyncio.CancelledError):pass

if __name__=='__main__':
    uvicorn.run(app,host='0.0.0.0',port=int(os.environ.get('PORT','8000')),access_log=False,ws_max_size=MAX_BODY,ws_max_queue=8,ws_ping_interval=None,ws_ping_timeout=30,limit_concurrency=64)
