import asyncio
import hmac
import json
import logging
import os
import re
import sqlite3
import time
from datetime import datetime, timezone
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
        CREATE TABLE IF NOT EXISTS management(id INTEGER PRIMARY KEY AUTOINCREMENT, incident TEXT NOT NULL, idx INTEGER NOT NULL, operation TEXT NOT NULL, percent INTEGER, status TEXT NOT NULL DEFAULT 'pending', result TEXT, created INTEGER NOT NULL, finished INTEGER);
        CREATE TABLE IF NOT EXISTS incident_chunks(incident TEXT NOT NULL, world TEXT NOT NULL, x INTEGER NOT NULL, z INTEGER NOT NULL, PRIMARY KEY(incident,x,z));
        CREATE INDEX IF NOT EXISTS incident_chunk_lookup ON incident_chunks(world,x,z);
        CREATE TABLE IF NOT EXISTS incident_times(incident TEXT PRIMARY KEY, created INTEGER, unlocked INTEGER);
        CREATE TABLE IF NOT EXISTS released_chunks(incident TEXT NOT NULL, idx INTEGER NOT NULL, PRIMARY KEY(incident,idx));
        CREATE TABLE IF NOT EXISTS cleanup_log(id TEXT PRIMARY KEY, payload TEXT NOT NULL, created INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS cleanup_created ON cleanup_log(created);
        CREATE TABLE IF NOT EXISTS archived_incidents(incident TEXT PRIMARY KEY);
        ''')
        for row in c.execute('SELECT id,payload FROM incidents WHERE id NOT IN (SELECT incident FROM incident_chunks)').fetchall():
            item=Incident.model_validate_json(row['payload'])
            index_incident(c,item)

def index_incident(c,item):
    c.executemany('INSERT OR IGNORE INTO incident_chunks VALUES(?,?,?,?)',[(item.id,item.world,k.x,k.z) for k in item.chunks])

def notify(c, chat, text, keyboard=None):
    c.execute('INSERT INTO outbox(chat,text,keyboard) VALUES(?,?,?)', (chat,text,json.dumps(keyboard) if keyboard else None))

def keys(incident):
    return kb([('🔓 Разблокировать',f'approve:{incident}'),('❌ Отказать',f'deny:{incident}')],[('📋 Управление чанками / проверка',f'open:{incident}')],[('🗂 Админ-меню','admin')])

def kb(*rows):
    return {'inline_keyboard':[[{'text':text,'callback_data':data} for text,data in row] for row in rows]}

def fmt_time(value):
    return datetime.fromtimestamp(value,timezone.utc).strftime('%d.%m.%Y %H:%M UTC') if value else 'не записано'

def admin_menu(c):
    counts=dict(c.execute('SELECT status,COUNT(*) FROM incidents WHERE id NOT IN (SELECT incident FROM archived_incidents) GROUP BY status').fetchall())
    notify(c,ADMIN_ID,f'⚙ Админ-меню AntiLagMachine\nАктивные: {counts.get("locked",0)}\nОжидают Minecraft: {counts.get("unlock_pending",0)}\nРанее разблокированные: {counts.get("unlocked",0)}',kb([('🚨 Активные','hist:a:0')],[('🗂 Ранее разблокированные','hist:u:0')],[('📋 Все блокировки','hist:t:0')],[('🧹 Самоочистка без блокировки','clean:0')],[('🗑 Очистить историю','clearhistory')]))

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
    buttons.append([('⚙ Меню','admin')]);notify(c,ADMIN_ID,f'{title} — стр. {page+1}'+('\nНет записей.' if not rows else ''),kb(*buttons))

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

def incident_menu(c,id):
    row,item=get_incident(c,id)
    if not row:notify(c,ADMIN_ID,'Блокировка не найдена.');return
    times=c.execute('SELECT * FROM incident_times WHERE incident=?',(id,)).fetchone()
    text=f'{id}\nМир: {item.world}\nСтатус: {row["status"]}\nПричина: {item.reason}\nСоздана: {fmt_time(times["created"] if times else None)}\nРазблокирована: {fmt_time(times["unlocked"] if times else None)}\n\n{load_text(item)}\n\n{builder_lines(item,10)}'
    # Old incidents can have many chunks: paginate chunk selection separately.
    buttons=[[('📍 Выбрать чанк','cl:'+id+':0')]]
    if row['status']=='locked':
        if len(item.chunks)==1:buttons.append([('🔍 Проверить',f'rv:{id}:0'),('🔒 Завершить проверку',f're:{id}:0')])
        buttons.append([('🔓 Разблокировать все чанки',f'approve:{id}')])
    buttons.append([('⚙ Меню','admin')]);notify(c,ADMIN_ID,text[:3800],kb(*buttons))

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
    notify(c,ADMIN_ID,f'{id} • чанк №{idx+1}\nМир: {item.world}\nX={k.x}, Z={k.z}\nТочка на поверхности при блокировке: {coords(item,k)}\nБлокировок в истории: {history_count}\nПричина выбранной блокировки: {item.reason}\n\nПорог — множитель лимитов событий и сущностей, а не гарантированный MSPT. Исключение отключает автоблокировку этого чанка до отмены.\nМожно разблокировать только выбранный чанк. Демонтированные механизмы остаются в резервной копии.',kb([('📊 Текущие данные',f'ins:{tag}')],[('🔍 Проверить',f'rv:{tag}'),('🔒 Завершить проверку',f're:{tag}')],[('Обычный 100%',f'p1:{tag}'),('150%',f'p2:{tag}')],[('200%',f'p3:{tag}'),('300%',f'p4:{tag}')],[('✏ Свой порог',f'custom:{tag}')],[('♾ Исключение навсегда',f'cf:{tag}')],[('🔓 Разблокировать чанк',f'uc:{tag}')],[('🔒 Заблокировать чанк',f'rl:{tag}')],[('🗂 История чанка',f'past:{tag}')],[('◀ К блокировке',f'open:{id}')]))

def enqueue_manage(c,id,idx,operation,percent=None):
    row,item=get_incident(c,id)
    if not row or not 0<=idx<len(item.chunks):return 'Чанк не найден.'
    if row['status']=='unlock_pending':return 'Дождись подтверждения общей разблокировки.'
    if operation in ('review_start','review_end','unlock_chunk') and row['status']!='locked':return 'Действие доступно только для активной блокировки.'
    if operation=='unlock_chunk' and c.execute('SELECT 1 FROM released_chunks WHERE incident=? AND idx=?',(id,idx)).fetchone():return 'Этот чанк уже разблокирован.'
    if operation=='policy' and (percent is None or (percent!=0 and not 100<=percent<=300)):return 'Допустимо 100–300% или исключение через кнопку.'
    pending=c.execute("SELECT 1 FROM management WHERE status='pending' LIMIT 1").fetchone()
    if pending:return 'Есть команда в ожидании Minecraft. Повтори после подтверждения.'
    c.execute('INSERT INTO management(incident,idx,operation,percent,created) VALUES(?,?,?,?,?)',(id,idx,operation,percent,int(time.time())))
    return 'Команда отправлена в очередь. Ожидаем подтверждения Minecraft.'

def details_text(d):
    mode='постоянное исключение' if d['percent']==0 else f'{d["percent"]}% от обычных лимитов'
    lines=[f'Мир: {d["world"]}; чанк X={d["x"]}, Z={d["z"]}',f'Точка на поверхности: X={d["x"]*16+8}, Y={d.get("block_y","не записано")}, Z={d["z"]*16+8}',f'Режим: {mode}',f'Блокировка: {d.get("lock_id","нет")}',f'Измерено: {fmt_time(d.get("time"))}',f'Весь сервер: TPS {d["tps"]:.2f}, MSPT {d["mspt"]:.2f}',f'Чанк: {"загружен" if d["loaded"] else "не загружен (не загружаем принудительно)"}']
    names={'REDSTONE':'Редстоун','PISTONS':'Поршни','DISPENSERS':'Раздатчики','HOPPERS':'Перемещения через воронки','FLUIDS':'Жидкости','PHYSICS':'Физика','FALLING_ACTIVITY':'Падение блоков','EXPLOSIONS':'Взрывы','SPAWNS':'Появление сущностей','FALLING_BLOCKS':'Падающие блоки','COBWEB_FALLING':'Падающие блоки в паутине (часть общего числа)','ITEMS':'Предметы','EXPERIENCE':'Опыт','VEHICLES':'Транспорт','MOBS':'Мобы','ARMOR_STANDS':'Стойки','PROJECTILES':'Снаряды','PRIMED_TNT':'Активированный TNT','OTHER_ENTITIES':'Прочие сущности','HOPPER_DENSITY':'Воронки'}
    if d.get('review_active'):lines.append(f'🔍 Проверка активна; копий: {d.get("review_blocks",0)}. Редактирование: Makakawo777.')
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
        if d['percent']==0:lines.append('Постоянное исключение отключает автоблокировку, но не базовые жёсткие лимиты.')
    lines.append('MSPT/TPS относятся ко всему серверу; это не измерение времени тика отдельного чанка.')
    return '\n'.join(lines)[:3800]

def auth(authorization: str = Header(default='')):
    if not SECRET or not hmac.compare_digest(authorization.encode(), ('Bearer '+SECRET).encode()):
        raise HTTPException(401, 'Unauthorized')

class Chunk(BaseModel):
    x: int
    z: int

class Builder(BaseModel):
    uuid: str = Field(pattern=r'^[0-9a-fA-F-]{36}$')
    name: str = Field(min_length=1, max_length=32)
    blocks: int = Field(ge=1, le=1000000)

class Incident(BaseModel):
    id: str = Field(pattern=r'^ALM-[A-Z0-9-]{1,48}$')
    server: str
    world: str = Field(min_length=1, max_length=128)
    chunks: list[Chunk] = Field(min_length=1, max_length=256)
    reason: str = Field(default='Lag machine', max_length=300)
    status: str = 'locked'
    builders: list[Builder] = Field(default_factory=list, max_length=16384)
    unknown_blocks: int = Field(default=0, ge=0, le=1000000)
    report_scope: str = Field(default="observed", pattern=r"^(observed|chunk)$")
    mechanism_builders: list[Builder] = Field(default_factory=list, max_length=16384)
    load: dict | None = None

class Ack(BaseModel):
    id: str
    status: str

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
    data=q.get('data',''); parts=data.split(':'); action=parts[0]
    if action in ('admin','hist','open','cl','ch','ins','p1','p2','p3','p4','cf','yes','custom','past','rl','rlok','rv','rvok','re','uc','ucok','clean','clog','clearhistory','clearok'):
        reply='Готово.'
        try:
            with db() as c:
                c.execute('BEGIN IMMEDIATE')
                if action=='admin' and len(parts)==1:admin_menu(c)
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
                    elif action=='custom':notify(c,ADMIN_ID,f'Отправь команду /limit {id} {idx+1} 175, заменив 175 своим процентом от 100 до 300. Это повысит пороги детекторов, не производительность сервера.',kb([('◀ Назад',f'ch:{id}:{idx}')]))
                    elif action=='past':
                        k=item.chunks[idx];past=c.execute('SELECT i.id,i.status FROM incident_chunks ch JOIN incidents i ON i.id=ch.incident WHERE ch.world=? AND ch.x=? AND ch.z=? ORDER BY i.rowid DESC LIMIT 20',(item.world,k.x,k.z)).fetchall()
                        buttons=[[(f'{r["id"]}: {r["status"]}',f'open:{r["id"]}')] for r in past];buttons.append([('◀ Назад',f'ch:{id}:{idx}')]);notify(c,ADMIN_ID,'История этого чанка (последние 20 блокировок):',kb(*buttons))
                    elif action=='cf':notify(c,ADMIN_ID,'Подтверди: автоблокировка этого чанка будет отключена до ручной отмены. Это может позволить повторную перегрузку сервера.',kb([('Подтвердить исключение',f'yes:{id}:{idx}')],[('Отмена',f'ch:{id}:{idx}')]))
                    elif action=='rl':notify(c,ADMIN_ID,'Подтвердить повторную блокировку? Механизмы будут остановлены, сохранённые компоненты демонтированы. Чанк должен быть загружен.',kb([('🔒 Подтвердить',f'rlok:{id}:{idx}')],[('Отмена',f'ch:{id}:{idx}')]))
                    elif action=='rlok':reply=enqueue_manage(c,id,idx,'relock')
                    elif action=='uc':notify(c,ADMIN_ID,'Снять защиту только выбранного чанка? Демонтированные компоненты не запускаются автоматически, обычная физика возобновится.',kb([('Подтвердить',f'ucok:{id}:{idx}')],[('Отмена',f'ch:{id}:{idx}')]))
                    elif action=='ucok':reply=enqueue_manage(c,id,idx,'unlock_chunk')
                    elif action=='rv':notify(c,ADMIN_ID,'Проверка активного чанка: сохранённые компоненты отображаются как копии, но не запускаются. Ломать может только Makakawo777 с правом alm.admin. По умолчанию 2 минуты.',kb([('🔍 Начать проверку',f'rvok:{id}:{idx}')],[('Отмена',f'ch:{id}:{idx}')]))
                    elif action=='rvok':reply=enqueue_manage(c,id,idx,'review_start')
                    elif action=='re':reply=enqueue_manage(c,id,idx,'review_end')
                    elif action=='ins':reply=enqueue_manage(c,id,idx,'inspect')
                    elif action in ('p1','p2','p3','p4','yes'):reply=enqueue_manage(c,id,idx,'policy',{'p1':100,'p2':150,'p3':200,'p4':300,'yes':0}[action])
                else:reply='Неизвестная команда.'
        except (ValueError,TypeError):reply='Некорректная команда.'
        try:await telegram(client,'answerCallbackQuery',{'callback_query_id':q['id'],'text':reply})
        except TelegramError:pass
        return
    action, _, incident = data.partition(':')
    reply = 'Блокировка не найдена или уже обработана.'
    if ID_RE.fullmatch(incident) and action in ('approve','deny'):
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            row = c.execute('SELECT status FROM incidents WHERE id=?',(incident,)).fetchone()
            if row and row['status']=='locked':
                if action=='approve' and c.execute("SELECT 1 FROM management WHERE incident=? AND status='pending'",(incident,)).fetchone():
                    reply='Дождись подтверждения текущей команды Minecraft.'
                elif action=='approve':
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
        with db() as c:
            if uid==ADMIN_ID:admin_menu(c)
            else:notify(c,uid,'Отправь ID с таблички, например ALM-0001. Администратор рассмотрит заявку.')
        return
    if text=='/admin' and uid==ADMIN_ID:
        with db() as c:admin_menu(c)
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
            if Incident.model_validate_json(old['payload']).model_dump()!=item.model_dump(): raise HTTPException(409,'ID already used')
            return {'id':item.id,'status':old['status']}
        c.execute('INSERT INTO incidents(id,payload,status) VALUES(?,?,?)',(item.id,payload,'locked'))
        index_incident(c,item)
        c.execute('INSERT OR IGNORE INTO incident_times(incident,created) VALUES(?,?)',(item.id,int(time.time())))
        points='\n'.join(coords(item,k) for k in item.chunks[:8])
        notify(c,ADMIN_ID,'🚨 Появилась блокировка. Проверь.\nID: '+item.id+'\nМир: '+item.world+'\n'+points,kb([('🔍 Проверить блокировку',f'open:{item.id}')]))
    return {'id':item.id,'status':'locked'}

class Cleanup(BaseModel):
    id: str = Field(pattern=r'^CL-[0-9a-f-]{36}$')
    server: str
    world: str = Field(min_length=1,max_length=128)
    x: int
    z: int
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
        c.execute('DELETE FROM cleanup_log WHERE created<?',(int(time.time())-30*86400,))
        c.execute('DELETE FROM cleanup_log WHERE id IN (SELECT id FROM cleanup_log ORDER BY created DESC,rowid DESC LIMIT -1 OFFSET 10000)')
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
    buttons.append([('⚙ Меню','admin')]);notify(c,ADMIN_ID,'🧹 Тихая очистка (без блокировки)\n'+('Выбери запись для координат и нагрузки.' if rows else 'Записей пока нет.'),kb(*buttons))

def cleanup_details(c,id):
    r=c.execute('SELECT payload FROM cleanup_log WHERE id=?',(id,)).fetchone()
    if not r:notify(c,ADMIN_ID,'Запись не найдена.');return
    d=Cleanup.model_validate_json(r['payload']);pseudo=Incident(id='ALM-CLEAN',server=d.server,world=d.world,chunks=[Chunk(x=d.x,z=d.z)],load=d.load)
    text=f'🧹 {CLEAN_NAMES[d.kind]}: {d.removed}\nМир: {d.world}\nЧанк X={d.x}, Z={d.z}\nТочка на поверхности: X={d.x*16+8}, Y={d.block_y if d.block_y is not None else "не записано"}, Z={d.z*16+8}\nВремя: {fmt_time(d.time)}\nНагрузка ДО очистки:\n'+load_text(pseudo).replace('на момент блокировки','до очистки')
    notify(c,ADMIN_ID,text[:3800],kb([('◀ Журнал','clean:0')],[('⚙ Меню','admin')]))

@app.get('/api/v1/commands', dependencies=[Depends(auth)])
def commands(server: str):
    if server!=SERVER: raise HTTPException(403,'Unknown server')
    with db() as c:
        rows=c.execute("SELECT id FROM incidents WHERE status='unlock_pending'").fetchall()
        pending=c.execute("SELECT * FROM management WHERE status='pending' ORDER BY id LIMIT 1").fetchone()
    result=[{'action':'unlock','id':r['id']} for r in rows]
    if pending:result.append({'action':'manage','command_id':pending['id'],'id':pending['incident'],'index':pending['idx'],'operation':pending['operation'],'percent':pending['percent']})
    return {'commands':result}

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
        inc=Incident.model_validate_json(c.execute('SELECT payload FROM incidents WHERE id=?',(item.id,)).fetchone()[0]);c.executemany('INSERT OR IGNORE INTO released_chunks VALUES(?,?)',[(item.id,idx) for idx in range(len(inc.chunks))])
        c.execute('INSERT INTO incident_times(incident,unlocked) VALUES(?,?) ON CONFLICT(incident) DO UPDATE SET unlocked=excluded.unlocked',(item.id,int(time.time())))
        users=c.execute('SELECT chat FROM requests WHERE incident=?',(item.id,)).fetchall()
        for u in users: notify(c,u['chat'],f'✅ {item.id}: территория разблокирована.')
        notify(c,ADMIN_ID,f'✅ {item.id}: Minecraft подтвердил разблокировку.')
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
        if not command:raise HTTPException(404,'Unknown command')
        if command['status']!='pending':return {'status':'ok'}
        row,inc=get_incident(c,command['incident']);idx=command['idx'];id=command['incident']
        if item.status=='ok':
            d=item.details or {};k=inc.chunks[idx]
            if d.get('world')!=inc.world or d.get('x')!=k.x or d.get('z')!=k.z or (command['operation']=='policy' and d.get('percent')!=command['percent']):raise HTTPException(400,'Wrong chunk or policy')
            try:text=details_text(d)
            except (KeyError,ValueError,TypeError,OverflowError):raise HTTPException(400,'Invalid details')
            result='✅ Minecraft подтвердил.\n'+text
            if command['operation']=='unlock_chunk':
                if d.get('lock_id')==id:raise HTTPException(400,'Chunk still locked')
                c.execute('INSERT OR IGNORE INTO released_chunks VALUES(?,?)',(id,idx))
                result='✅ Выбранный чанк разблокирован.\n'+text
                if item.all_released:
                    c.executemany('INSERT OR IGNORE INTO released_chunks VALUES(?,?)',[(id,n) for n in range(len(inc.chunks))])
                    c.execute("UPDATE incidents SET status='unlocked' WHERE id=?",(id,))
                    c.execute('INSERT INTO incident_times(incident,unlocked) VALUES(?,?) ON CONFLICT(incident) DO UPDATE SET unlocked=excluded.unlocked',(id,int(time.time())))
                    for u in c.execute('SELECT chat FROM requests WHERE incident=?',(id,)).fetchall():notify(c,u['chat'],f'✅ {id}: территория разблокирована.')
            if command['operation']=='review_start':result='🔍 Проверка началась. Карантин активен.\n'+result
            if command['operation']=='review_end':result='🔒 Проверка завершена. Карантин активен.\n'+result
            if command['operation']=='policy' and row['status']=='locked':
                if len(inc.chunks)==1 and command['percent']!=100:
                    c.execute("UPDATE incidents SET status='unlock_pending' WHERE id=? AND status='locked'",(id,))
                    c.execute("UPDATE requests SET status='approved' WHERE incident=? AND status='pending'",(id,))
                    result+='\nТекущая блокировка поставлена в очередь на снятие; ждём отдельного подтверждения.'
                else:result+='\nТекущая блокировка остаётся. Снять её можно отдельно в меню блокировки.'
        else:result='❌ Minecraft не применил команду: '+(item.error or 'неизвестная ошибка')[:200]
        c.execute('UPDATE management SET status=?,result=?,finished=? WHERE id=?',(item.status,item.model_dump_json(),int(time.time()),item.command_id))
        notify(c,ADMIN_ID,result[:3900],kb([('📍 Управление чанком',f'ch:{id}:{idx}')],[('⚙ Меню','admin')]))
    return {'status':'ok'}

if __name__=='__main__':
    uvicorn.run(app,host='0.0.0.0',port=int(os.environ.get('PORT','8000')))
