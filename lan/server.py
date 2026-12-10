"""Part Folio LAN host. Start from the console on the computer holding the data."""
import datetime as dt
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import ssl
import threading
import time
from contextlib import closing
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parent
DATA = ROOT / 'server_data'
PORT = 8443
LIMIT = 16 * 1024 * 1024
SESSION = '__Host-partfolio'
failures = {}
guard = threading.Lock()


class Problem(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def need(condition, status, message):
    if not condition:
        raise Problem(status, message)


def connect():
    db = sqlite3.connect(DATA / 'workspace.sqlite', timeout=10)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    return db


def secret_file(path, contents):
    with path.open('xb') as f:
        f.write(contents)
    path.chmod(0o600)


def initialise():
    DATA.mkdir(mode=0o700, exist_ok=True)
    with closing(connect()) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS workspace(id INTEGER PRIMARY KEY CHECK(id=1),rev INTEGER,body TEXT);
        INSERT OR IGNORE INTO workspace VALUES(1,0,'{"active":null,"projects":[]}');
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE COLLATE NOCASE,
        display TEXT,role TEXT,salt BLOB,digest BLOB,sealed BLOB);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user INTEGER REFERENCES users ON DELETE CASCADE,expires REAL);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,at TEXT,username TEXT,display TEXT,role TEXT,action TEXT,details TEXT);
        """)
        with db:
            db.execute("UPDATE users SET role='Manager' WHERE role='Admin' AND id<>(SELECT MIN(id) FROM users WHERE role='Admin')")
        keypath = DATA / 'engineer-password.key'
        if not keypath.exists():
            if db.execute('SELECT 1 FROM users WHERE sealed IS NOT NULL').fetchone():
                raise SystemExit('Restore engineer-password.key from the server backup.')
            secret_file(keypath, Fernet.generate_key())
    return Fernet(keypath.read_bytes())


def derive(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000)


def create_user(db, display, username, password, role, vault):
    need(isinstance(username,str) and re.fullmatch(r'[A-Za-z0-9._-]{1,64}', username),400,'Use 1–64 letters, digits, dots, underscores or hyphens for the username.')
    need(isinstance(display,str) and 0<len(display.strip())<=100,400,'Enter a display name (up to 100 characters).')
    need(role in ('Engineer','Manager','Admin'),400,'Choose Engineer or Admin.')
    need(isinstance(password,str) and 8<=len(password)<=256,400,'Use a password of 8–256 characters.')
    salt=os.urandom(24)
    try:
        db.execute('INSERT INTO users(username,display,role,salt,digest,sealed) VALUES(?,?,?,?,?,?)',
                   (username,display.strip(),role,salt,derive(password,salt),vault.encrypt(password.encode()) if role!='Admin' else None))
    except sqlite3.IntegrityError:
        raise Problem(409,'That username already exists.')


def public(row):
    return {k:row[k] for k in ('id','username','display','role')}


def addresses():
    ips={'127.0.0.1'}
    try:
        ips.update(socket.gethostbyname_ex(socket.gethostname())[2])
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.connect(('192.0.2.1',9));ips.add(s.getsockname()[0])
    except OSError:
        pass
    return sorted(ips)


def certificate(ips):
    certpath,keypath=DATA/'server.crt',DATA/'tls.key'
    if certpath.exists() and keypath.exists():
        cert=x509.load_pem_x509_certificate(certpath.read_bytes())
    else:
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        now=dt.datetime.now(dt.timezone.utc)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Part Folio LAN')])
        names=[x509.DNSName('localhost'),*[x509.IPAddress(ipaddress.ip_address(ip)) for ip in ips]]
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=5))
              .not_valid_after(now+dt.timedelta(days=365)).add_extension(x509.SubjectAlternativeName(names),False)
              .sign(key,hashes.SHA256()))
        secret_file(keypath,key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        certpath.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert.fingerprint(hashes.SHA256()).hex()


def valid_workspace(s):
    need(isinstance(s,dict) and isinstance(s.get('projects'),list),400,'Invalid workspace.')
    groups=s['projects']+([s['inventory']] if 'inventory' in s else [])
    ids=set()
    for b in groups:
        need(isinstance(b,dict) and isinstance(b.get('id'),str) and b['id'] not in ids
             and isinstance(b.get('name'),str) and isinstance(b.get('rows'),list)
             and type(b.get('build')) is int and b['build']>=0,400,'Invalid project.')
        ids.add(b['id'])
        for r in b['rows']:
            need(isinstance(r,dict) and isinstance(r.get('id'),str) and isinstance(r.get('type'),str)
                 and type(r.get('qty')) is int and r['qty']>0 and type(r.get('stock')) is int and r['stock']>=0,400,'Invalid BOM line.')


def audit(db,user,action,details):
    db.execute('INSERT INTO audit(at,username,display,role,action,details) VALUES(?,?,?,?,?,?)',
               (dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds'),user['username'],user['display'],user['role'],action,details))


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def respond(self,status,data,kind='application/json',cookie=None):
        if kind=='application/json':
            data=json.dumps(data,ensure_ascii=True).encode()
        self.send_response(status)
        self.send_header('Content-Type',kind)
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('X-Frame-Options','DENY')
        if cookie:self.send_header('Set-Cookie',cookie)
        self.end_headers()
        self.wfile.write(data)

    def handle_api(self,post):
        url=urlsplit(self.path);path=url.path
        data={}
        if post:
            need(self.headers.get('X-Part-Folio')=='1' and self.headers.get_content_type()=='application/json',403,'Invalid request.')
            origin=self.headers.get('Origin')
            need(not origin or origin=='https://'+self.headers.get('Host',''),403,'Invalid origin.')
            size=int(self.headers.get('Content-Length','0'))
            need(0<size<=LIMIT,413,'Request is empty or exceeds 16 MB.')
            data=json.loads(self.rfile.read(size))
            need(isinstance(data,dict),400,'Invalid request.')
        cookies=SimpleCookie();cookies.load(self.headers.get('Cookie',''))
        raw=cookies[SESSION].value if SESSION in cookies else ''
        token=hashlib.sha256(raw.encode()).hexdigest()
        with closing(connect()) as db,db:
            if post:db.execute('BEGIN IMMEDIATE')
            user=db.execute('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user WHERE s.token=? AND s.expires>?',(token,time.time())).fetchone()
            if not post and path in ('/','/login'):
                filename='Part_Folio_LAN.html' if user else 'login.html'
                return self.respond(200,(ROOT/filename).read_bytes(),'text/html; charset=utf-8')
            if post and path in ('/api/login','/api/reveal'):
                ip=self.client_address[0]
                with guard:
                    now=time.monotonic()
                    failures[ip]=[t for t in failures.get(ip,[]) if now-t<120]
                    need(len(failures[ip])<12,429,'Too many attempts. Try again in two minutes.')
            if post and path=='/api/login':
                u=db.execute('SELECT * FROM users WHERE username=?',(str(data.get('username','')),)).fetchone()
                pw=data.get('password','')
                need(isinstance(pw,str) and len(pw)<=256,400,'Invalid password.')
                if not hmac.compare_digest(derive(pw,u['salt'] if u else bytes(24)),u['digest'] if u else bytes(32)):
                    with guard:failures[ip].append(time.monotonic())
                    raise Problem(401,'Incorrect username or password.')
                if u['role']!='Admin' and u['sealed'] is None:
                    db.execute('UPDATE users SET sealed=? WHERE id=?',(self.server.vault.encrypt(pw.encode()),u['id']))
                raw=secrets.token_urlsafe(32);db.execute('DELETE FROM sessions WHERE expires<?',(time.time(),))
                db.execute('INSERT INTO sessions VALUES(?,?,?)',(hashlib.sha256(raw.encode()).hexdigest(),u['id'],time.time()+43200))
                db.commit()
                return self.respond(200,public(u),cookie=f'{SESSION}={raw}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=43200')
            need(user is not None,401,'Please sign in.')
            if post and path=='/api/logout':
                db.execute('DELETE FROM sessions WHERE token=?',(token,));db.commit()
                return self.respond(200,{},cookie=f'{SESSION}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0')
            if not post and path=='/api/workspace':
                row=db.execute('SELECT * FROM workspace WHERE id=1').fetchone()
                result={'rev':row['rev'],'user':public(user)}
                if parse_qs(url.query).get('since',[''])[0]!=str(row['rev']):result['state']=json.loads(row['body'])
                return self.respond(200,result)
            if not post and path=='/api/audit.csv':
                need(user['role']=='Admin',403,'Administrator access required.')
                rows=db.execute('SELECT at,display,username,role,action,details FROM audit ORDER BY id').fetchall()
                import csv,io
                output=io.StringIO();writer=csv.writer(output);writer.writerow(['When (UTC)','Display name','Username','Role','Action','Details'])
                writer.writerows([tuple(r) for r in rows])
                return self.respond(200,output.getvalue().encode('utf-8-sig'),'text/csv; charset=utf-8')
            if post and path=='/api/reset':
                need(user['role'] in ('Admin','Manager'),403,'Complete reset requires a Manager or Admin.')
                cur=db.execute('UPDATE workspace SET body=?,rev=rev+1 WHERE id=1 AND rev=?',(json.dumps({'projects':[],'active':None}),data.get('rev')))
                need(cur.rowcount==1,409,'Workspace changed. Refresh and confirm again.')
                audit(db,user,'Complete workspace reset','Cleared shared projects, inventory and settings')
                db.commit()
                return self.respond(200,{})
            if post and path=='/api/workspace':
                valid_workspace(data.get('state'))
                if user['role']=='Engineer' and not data['state']['projects'] and not data['state'].get('inventory',{}).get('rows'):
                    prev=json.loads(db.execute('SELECT body FROM workspace WHERE id=1').fetchone()[0])
                    need(not prev['projects'] and not prev.get('inventory',{}).get('rows'),403,'Clearing the whole inventory requires a Manager or Admin.')
                cur=db.execute('UPDATE workspace SET body=?,rev=rev+1 WHERE id=1 AND rev=?',(json.dumps(data['state'],separators=(',',':')),data.get('rev')))
                need(cur.rowcount==1,409,'Another user saved changes first. Close the editor, refresh, then reapply your change.')
                audit(db,user,'Workspace saved','Shared BOM, inventory or settings updated')
                rev=db.execute('SELECT rev FROM workspace').fetchone()[0];db.commit()
                return self.respond(200,{'rev':rev})
            need(path in ('/api/users','/api/remove','/api/reveal','/api/role'),404,'Page not found.')
            need(user['role'] in ('Admin','Manager'),403,'Account management access required.')
            if path=='/api/users':
                if post:
                    allowed=('Engineer','Manager') if user['role']=='Admin' else ('Engineer',)
                    need(data.get('role') in allowed,403,'You cannot create this role.')
                    create_user(db,data.get('display'),data.get('username'),data.get('password'),data.get('role'),self.server.vault);audit(db,user,'Account created',data.get('role')+' account '+data.get('username'));db.commit()
                return self.respond(200,[public(r) for r in db.execute('SELECT * FROM users ORDER BY username') if user['role']=='Admin' or r['role']=='Engineer'])
            need(post,405,'Use POST.')
            target=db.execute('SELECT * FROM users WHERE id=?',(data.get('id'),)).fetchone()
            need(target is not None,404,'Account no longer exists.')
            need(target['role']=='Engineer' or (user['role']=='Admin' and target['role']=='Manager'),403,'You cannot manage this account.')
            if path=='/api/role':
                need(user['role']=='Admin' and data.get('role') in ('Engineer','Manager'),403,'Only the Admin can change roles.')
                db.execute('UPDATE users SET role=? WHERE id=?',(data['role'],target['id']));audit(db,user,'Role changed',target['username']+' changed to '+data['role'])
                db.execute('DELETE FROM sessions WHERE user=?',(target['id'],));db.commit()
                return self.respond(200,{})
            if path=='/api/remove':
                need(user['id']!=target['id'],400,'Another administrator must remove your signed-in account.')
                audit(db,user,'Account removed',target['username']+' ('+target['role']+')');db.execute('DELETE FROM users WHERE id=?',(target['id'],));db.commit()
                return self.respond(200,{})
            need(target['sealed'] is not None,409,'This migrated account must sign in once before its password can be viewed.')
            pw=data.get('password','')
            if not isinstance(pw,str) or len(pw)>256 or not hmac.compare_digest(derive(pw,user['salt']),user['digest']):
                with guard:failures[ip].append(time.monotonic())
                raise Problem(403,'Incorrect password for your signed-in account.')
            audit(db,user,'Engineer password viewed',target['username']);db.commit();return self.respond(200,{'password':self.server.vault.decrypt(target['sealed']).decode()})

    def dispatch(self,post):
        try:self.handle_api(post)
        except Problem as e:self.respond(e.status,{'error':str(e)})
        except (ValueError,TypeError,UnicodeError):self.respond(400,{'error':'Invalid request data.'})
        except (BrokenPipeError,ConnectionResetError):pass
        except Exception as e:
            print('Request failed:',type(e).__name__,flush=True)
            self.respond(500,{'error':'Server error. Check the host console.'})

    def do_GET(self):self.dispatch(False)
    def do_POST(self):self.dispatch(True)


def main():
    os.umask(0o077)
    vault=initialise()
    with closing(connect()) as db,db:
        if not db.execute('SELECT 1 FROM users LIMIT 1').fetchone():
            print('Create the first administrator on this host.')
            while True:
                display=input('Display name: ').strip();username=input('Username: ').strip()
                password=getpass.getpass('Password (8 or more characters): ')
                if password!=getpass.getpass('Confirm password: '):
                    print('Passwords differ. Try again.');continue
                try:create_user(db,display,username,password,'Admin',vault);break
                except Problem as e:print(e)
    ips=addresses();fingerprint=certificate(ips)
    srv=ThreadingHTTPServer(('0.0.0.0',PORT),Handler);srv.vault=vault
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(DATA/'server.crt',DATA/'tls.key')
    srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
    print(f'Host: https://localhost:{PORT}')
    for ip in ips:
        if not ip.startswith('127.'):print(f'Team: https://{ip}:{PORT}')
    print('Certificate SHA-256:',fingerprint,'\nKeep this window open. Ctrl+C stops the server.',flush=True)
    try:srv.serve_forever()
    except KeyboardInterrupt:pass
    finally:srv.server_close()


if __name__=='__main__':main()
