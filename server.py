import asyncio
import hmac
import json
import logging
import os
import re
import sqlite3
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path

import httpx
import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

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

@contextmanager
def db():
    con = sqlite3.connect(DB, timeout=5)
    con.row_factory = sqlite3.Row
    try:
        with con:
            yield con
    finally:
        con.close()

def init_db():
    DB.parent.mkdir(parents=True, exist_ok=True)
    with db() as c:
        c.executescript('''
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, payload TEXT NOT NULL, status TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, incident TEXT NOT NULL, chat INTEGER NOT NULL, status TEXT NOT NULL, UNIQUE(incident,chat));
        CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY, chat INTEGER NOT NULL, text TEXT NOT NULL, keyboard TEXT);
        CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        ''')

def notify(c, chat, text, keyboard=None):
    c.execute('INSERT INTO outbox(chat,text,keyboard) VALUES(?,?,?)', (chat,text,json.dumps(keyboard) if keyboard else None))

def keys(incident):
    return {'inline_keyboard': [[{'text':'🔓 Разблокировать','callback_data':f'approve:{incident}'}, {'text':'❌ Отказать','callback_data':f'deny:{incident}'}]]}

def auth(authorization: str = Header(default='')):
    if not SECRET or not hmac.compare_digest(authorization.encode(), ('Bearer '+SECRET).encode()):
        raise HTTPException(401, 'Unauthorized')

class Chunk(BaseModel):
    x: int
    z: int

class Incident(BaseModel):
    id: str = Field(pattern=r'^ALM-[A-Z0-9-]{1,48}$')
    server: str
    world: str = Field(min_length=1, max_length=128)
    chunks: list[Chunk] = Field(min_length=1, max_length=256)
    reason: str = Field(default='Lag machine', max_length=300)
    status: str = 'locked'

class Ack(BaseModel):
    id: str
    status: str

async def telegram(client, method, data):
    response = await client.post(f'https://api.telegram.org/bot{BOT_TOKEN}/{method}', json=data)
    result = response.json()
    if not result.get('ok'):
        raise TelegramError(result.get('error_code', response.status_code))
    return result.get('result')

class TelegramError(Exception):
    def __init__(self, code):
        self.code = code

async def callback(client, q):
    user = q.get('from', {})
    if user.get('id') != ADMIN_ID or q.get('message', {}).get('chat', {}).get('id') != ADMIN_ID:
        await telegram(client, 'answerCallbackQuery', {'callback_query_id':q['id'],'text':'Нет доступа','show_alert':True})
        return
    action, _, incident = q.get('data', '').partition(':')
    reply = 'Блокировка не найдена или уже обработана.'
    if ID_RE.fullmatch(incident) and action in ('approve','deny'):
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            row = c.execute('SELECT status FROM incidents WHERE id=?',(incident,)).fetchone()
            if row and row['status']=='locked':
                if action=='approve':
                    c.execute("UPDATE incidents SET status='unlock_pending' WHERE id=?",(incident,))
                    c.execute("UPDATE requests SET status='approved' WHERE incident=? AND status='pending'",(incident,))
                    reply = 'Команда отправлена в очередь. Ожидаем Minecraft.'
                    notify(c, ADMIN_ID, f'{incident}: {reply}')
                else:
                    users = c.execute("SELECT chat FROM requests WHERE incident=? AND status='pending'",(incident,)).fetchall()
                    c.execute("UPDATE requests SET status='denied' WHERE incident=? AND status='pending'",(incident,))
                    for u in users: notify(c,u['chat'],f'{incident}: заявка отклонена. Чанки остаются закрытыми.')
                    reply = 'Заявки отклонены.' if users else 'Нет ожидающих заявок.'
    try:
        await telegram(client,'answerCallbackQuery',{'callback_query_id':q['id'],'text':reply})
    except TelegramError:
        pass

def message(m):
    chat=m.get('chat',{})
    if chat.get('type')!='private' or not isinstance(m.get('text'),str): return
    uid=chat['id']
    text=m['text'].strip()
    if text.split(maxsplit=1)[0:1] in (['/start'],['/help']):
        with db() as c: notify(c,uid,'Отправь ID с таблички, например ALM-0001. Администратор рассмотрит заявку.')
        return
    if text.startswith('/request '): text=text.split(maxsplit=1)[1]
    if text.startswith('/status ') and uid==ADMIN_ID:
        incident=text.split(maxsplit=1)[1].upper()
        with db() as c:
            row=c.execute('SELECT status FROM incidents WHERE id=?',(incident,)).fetchone()
            notify(c,uid,f'{incident}: {row["status"] if row else "не найден"}')
        return
    incident=text.upper()
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        if not ID_RE.fullmatch(incident):
            notify(c,uid,'Введи ID с таблички, например ALM-0001.'); return
        row=c.execute('SELECT status FROM incidents WHERE id=?',(incident,)).fetchone()
        if not row:
            notify(c,uid,'Блокировка не найдена. Проверь ID.'); return
        if row['status']!='locked':
            notify(c,uid,'Территория уже разблокирована.' if row['status']=='unlocked' else 'Разблокировка уже ожидает подтверждения Minecraft.'); return
        cur=c.execute('INSERT OR IGNORE INTO requests(incident,chat,status) VALUES(?,?,?)',(incident,uid,'pending'))
        if not cur.rowcount:
            notify(c,uid,'Заявка на этот ID уже была отправлена.'); return
        notify(c,uid,f'Заявка {incident} принята. Ожидай решения администратора.')
        notify(c,ADMIN_ID,f'🔔 Заявка на разблокировку\nID: {incident}',keys(incident))

async def polling(client):
    while True:
        try:
            await telegram(client,'deleteWebhook',{'drop_pending_updates':False})
            break
        except Exception as e:
            log.warning('Telegram initialization failed: %s',type(e).__name__); await asyncio.sleep(5)
    while True:
        try:
            with db() as c:
                r=c.execute("SELECT value FROM state WHERE key='offset'").fetchone()
            offset=int(r['value']) if r else 0
            updates=await telegram(client,'getUpdates',{'offset':offset,'timeout':20,'allowed_updates':['message','callback_query']})
            for u in updates:
                if 'message' in u: message(u['message'])
                elif 'callback_query' in u: await callback(client,u['callback_query'])
                with db() as c: c.execute("INSERT OR REPLACE INTO state(key,value) VALUES('offset',?)",(str(u['update_id']+1),))
        except Exception as e:
            log.warning('Telegram polling failed: %s',type(e).__name__); await asyncio.sleep(3)

async def delivery(client):
    while True:
        with db() as c: rows=c.execute('SELECT * FROM outbox ORDER BY id LIMIT 30').fetchall()
        for r in rows:
            try:
                data={'chat_id':r['chat'],'text':r['text']}
                if r['keyboard']: data['reply_markup']=json.loads(r['keyboard'])
                await telegram(client,'sendMessage',data)
            except TelegramError as e:
                if e.code not in (400,403): continue
                log.warning('Undeliverable Telegram notification: %s',r['id'])
            except Exception: continue
            with db() as c: c.execute('DELETE FROM outbox WHERE id=?',(r['id'],))
        await asyncio.sleep(2)

@asynccontextmanager
async def lifespan(app):
    if not BOT_TOKEN or ADMIN_ID<=0 or len(SECRET)<32:
        raise RuntimeError('Set BOT_TOKEN, ADMIN_ID and API_SECRET (at least 32 characters)')
    init_db()
    async with httpx.AsyncClient(timeout=35) as client:
        tasks=[asyncio.create_task(polling(client)),asyncio.create_task(delivery(client))]
        try: yield
        finally:
            for task in tasks: task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)

app=FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

@app.get('/health')
def health(): return {'status':'ok'}

@app.post('/api/v1/incidents', dependencies=[Depends(auth)])
def add_incident(item: Incident):
    if item.server!=SERVER or item.status!='locked' or not ID_RE.fullmatch(item.id):
        raise HTTPException(400,'Invalid incident')
    payload=item.model_dump_json()
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        old=c.execute('SELECT * FROM incidents WHERE id=?',(item.id,)).fetchone()
        if old:
            if json.loads(old['payload'])!=json.loads(payload): raise HTTPException(409,'ID already used')
            return {'id':item.id,'status':old['status']}
        c.execute('INSERT INTO incidents VALUES(?,?,?)',(item.id,payload,'locked'))
        notify(c,ADMIN_ID,f'🚨 Лаг-машина\nID: {item.id}\nМир: {item.world}\nЧанков: {len(item.chunks)}\nПричина: {item.reason}',keys(item.id))
    return {'id':item.id,'status':'locked'}

@app.get('/api/v1/commands', dependencies=[Depends(auth)])
def commands(server: str):
    if server!=SERVER: raise HTTPException(403,'Unknown server')
    with db() as c: rows=c.execute("SELECT id FROM incidents WHERE status='unlock_pending'").fetchall()
    return {'commands':[{'action':'unlock','id':r['id']} for r in rows]}

@app.post('/api/v1/ack', dependencies=[Depends(auth)])
def ack(item: Ack):
    if item.status!='unlocked': raise HTTPException(400,'Invalid status')
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        row=c.execute('SELECT status FROM incidents WHERE id=?',(item.id,)).fetchone()
        if not row: raise HTTPException(404,'Unknown incident')
        if row['status']=='unlocked': return {'status':'unlocked'}
        if row['status']!='unlock_pending': raise HTTPException(409,'Not approved')
        c.execute("UPDATE incidents SET status='unlocked' WHERE id=?",(item.id,))
        users=c.execute('SELECT chat FROM requests WHERE incident=?',(item.id,)).fetchall()
        for u in users: notify(c,u['chat'],f'✅ {item.id}: территория разблокирована.')
        notify(c,ADMIN_ID,f'✅ {item.id}: Minecraft подтвердил разблокировку.')
    return {'status':'unlocked'}

if __name__=='__main__':
    uvicorn.run(app,host='0.0.0.0',port=int(os.environ.get('PORT','8000')))
