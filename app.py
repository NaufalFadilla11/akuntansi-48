"""Sistem B: Akuntansi (Python + Flask + SQLite). Terpisah dari Sistem A (Node.js + Express + MySQL)."""
import hmac, json, os, re, sqlite3, time
from datetime import date, datetime, timedelta, timezone
from functools import wraps

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from db import init_db, koneksi
from jwt_util import sign, verify

PORT = int(os.environ.get('PORT', 4000))
JWT_SECRET = os.environ.get('AKUNTANSI_JWT_SECRET', 'rahasia-jwt-akuntansi')
CLIENT_ID = os.environ.get('CLIENT_ID', 'kasir-app')
CLIENT_SECRET = os.environ.get('CLIENT_SECRET', 'rahasia-kasir')
PROD = os.environ.get('APP_ENV') == 'production'                      # mode hosting
HOST = os.environ.get('HOST', '127.0.0.1')                            # di hosting isi 0.0.0.0
UI_USER = os.environ.get('AKUNTANSI_USER', 'akuntan')                 # login untuk membuka halaman akuntansi
UI_PASSWORD = os.environ.get('AKUNTANSI_PASSWORD', '' if PROD else 'akuntan123')
if PROD:   # di hosting wajib memakai rahasia sendiri, bukan nilai contoh
    kurang = [k for k in ('AKUNTANSI_JWT_SECRET', 'CLIENT_SECRET', 'AKUNTANSI_PASSWORD') if not os.environ.get(k)]
    if kurang:
        raise SystemExit('Mode production: variabel ini wajib diisi: ' + ', '.join(kurang))

app = Flask(__name__, static_folder='public', static_url_path='')
app.json.ensure_ascii = False
app.json.sort_keys = False
if PROD or os.environ.get('TRUST_PROXY'):
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)         # IP asli dari header proxy hosting
init_db()                                                             # aman dipanggil berulang, juga saat dijalankan lewat gunicorn


def waktu():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')

def body():
    b = request.get_json(silent=True)
    return b if isinstance(b, dict) else {}

def num(n):
    n = float(n)
    return int(n) if n.is_integer() else n

def tulis(sql, params=()):
    c = koneksi()
    try:
        with c:
            c.execute(sql, params)
    finally:
        c.close()

def url_lengkap():
    return request.path + ('?' + request.query_string.decode() if request.query_string else '')


# ---------- Logging: setiap percobaan masuk integration_logs ----------
def reply(status, hasil, pesan, **extra):
    b = body()
    payload = None
    if request.method == 'POST':
        pb = dict(b)
        if pb.get('client_secret'):
            pb['client_secret'] = '***'          # rahasia tidak dicatat
        else:
            pb.pop('client_secret', None)
        payload = json.dumps(pb, ensure_ascii=False)
    tulis('INSERT INTO integration_logs (waktu,method,endpoint,transaction_id,request_id,status_code,hasil,pesan,payload) '
          'VALUES (?,?,?,?,?,?,?,?,?)',
          (waktu(), request.method, url_lengkap(),
           b['transaction_id'] if isinstance(b.get('transaction_id'), str) else None,
           b['request_id'] if isinstance(b.get('request_id'), str) else None,
           status, hasil, pesan, payload))
    return jsonify({('error' if status >= 400 else 'message'): pesan, **extra}), status


# ---------- Keamanan: JWT ----------
# Sistem A menukar client_id + client_secret dengan token bertanda tangan (berlaku 15 menit)
@app.post('/api/auth/token')
def terbitkan_token():
    b = body()
    ip = request.remote_addr
    if terblokir(ip):
        return reply(429, 'RATE_LIMIT', 'Terlalu banyak percobaan, coba lagi beberapa menit lagi')
    if b.get('client_id') != CLIENT_ID or b.get('client_secret') != CLIENT_SECRET:
        catat_gagal(ip)
        return reply(401, 'UNAUTHORIZED', 'client_id atau client_secret salah')
    t = sign({'sub': CLIENT_ID, 'typ': 'svc', 'scope': 'item:read jurnal:write'}, JWT_SECRET, 900)
    return reply(200, 'SUCCESS', 'Token diterbitkan (berlaku 15 menit)', access_token=t, token_type='Bearer', expires_in=900)

def auth(f):
    """Setiap permintaan integrasi wajib membawa header Authorization: Bearer <token>."""
    @wraps(f)
    def pembungkus(*a, **k):
        try:
            h = request.headers.get('Authorization', '')
            request.client = verify(h[7:] if h.startswith('Bearer ') else h, JWT_SECRET)
            if request.client.get('typ') != 'svc':
                raise ValueError('jenis token salah')
        except ValueError as e:
            return reply(401, 'UNAUTHORIZED', 'Token ditolak: ' + str(e))
        return f(*a, **k)
    return pembungkus


# ---------- Pembatas percobaan (aktif di mode production) ----------
_gagal = {}
def terblokir(ip):
    g = _gagal.get(ip)
    return PROD and bool(g and g[0] >= 5 and time.time() < g[1])

def catat_gagal(ip):
    if not PROD:
        return
    g = _gagal.get(ip)
    if not g or time.time() > g[1]:
        _gagal[ip] = [1, time.time() + 300]
    else:
        g[0] += 1


# ---------- Login halaman akuntansi (token jenis 'ui', terpisah dari token layanan Sistem A) ----------
@app.post('/api/login')
def login_ui():
    ip = request.remote_addr
    if terblokir(ip):
        return jsonify(error='Terlalu banyak percobaan login. Coba lagi beberapa menit lagi.'), 429
    b = body()
    ok_u = hmac.compare_digest(str(b.get('username') or '').encode(), UI_USER.encode())
    ok_p = hmac.compare_digest(str(b.get('password') or '').encode(), UI_PASSWORD.encode())
    if not (ok_u and ok_p and UI_PASSWORD):
        catat_gagal(ip)
        return jsonify(error='Username atau password salah'), 401
    _gagal.pop(ip, None)
    return jsonify(token=sign({'sub': UI_USER, 'typ': 'ui'}, JWT_SECRET, 8 * 3600), nama=UI_USER)

def auth_ui(f):
    @wraps(f)
    def pembungkus(*a, **k):
        try:
            h = request.headers.get('Authorization', '')
            if verify(h[7:] if h.startswith('Bearer ') else h, JWT_SECRET).get('typ') != 'ui':
                raise ValueError('jenis token salah')
        except ValueError as e:
            return jsonify(error='Silakan login: ' + str(e)), 401
        return f(*a, **k)
    return pembungkus


# ---------- Endpoint sinkron: validasi kode barang ----------
@app.get('/api/item/<kode>')
@auth
def cek_item(kode):
    c = koneksi()
    try:
        r = c.execute('SELECT i.item_code, i.kode_akun, c.nama_akun FROM item_akun i '
                      'JOIN coa c ON c.kode_akun = i.kode_akun WHERE i.item_code = ?', (kode,)).fetchone()
    finally:
        c.close()
    if not r:
        return reply(404, 'REJECTED', f'Kode barang {kode} belum punya akun perkiraan')
    tulis('INSERT INTO integration_logs (waktu,method,endpoint,status_code,hasil,pesan) VALUES (?,?,?,?,?,?)',
          (waktu(), 'GET', url_lengkap(), 200, 'SUCCESS', 'Kode valid → akun ' + r['kode_akun']))
    return jsonify(dict(r))


# ---------- Pendaftaran barang: akun pendapatan per barang dibuat/diperbarui otomatis ----------
@app.put('/api/item/<kode>')
@auth
def daftar_item(kode):
    nama = str(body().get('nama') or '').strip()
    if not nama or len(nama) > 60:
        return reply(422, 'REJECTED', 'nama barang wajib diisi (maksimal 60 karakter)')
    nama_akun = 'Pendapatan ' + nama
    c = koneksi()
    try:
        ada = c.execute('SELECT kode_akun FROM item_akun WHERE item_code = ?', (kode,)).fetchone()
        if ada:
            with c:
                c.execute('UPDATE coa SET nama_akun = ? WHERE kode_akun = ?', (nama_akun, ada['kode_akun']))
            return reply(200, 'SUCCESS', f'Akun {ada["kode_akun"]} diperbarui menjadi "{nama_akun}"',
                         item_code=kode, kode_akun=ada['kode_akun'], nama_akun=nama_akun)
        mx = c.execute("SELECT MAX(kode_akun) FROM coa WHERE kode_akun GLOB '41[0-9][0-9]'").fetchone()[0]
        baru = str((int(mx) if mx else 4100) + 1)
        if int(baru) > 4199:
            return reply(422, 'REJECTED', 'Nomor akun pendapatan (4101-4199) sudah habis')
        try:
            with c:
                c.execute('INSERT INTO coa (kode_akun,nama_akun,tipe,sistem) VALUES (?,?,?,1)', (baru, nama_akun, 'Pendapatan'))
                c.execute('INSERT INTO item_akun VALUES (?,?)', (kode, baru))
        except sqlite3.Error:
            return reply(500, 'ERROR', 'Gagal membuat akun')
        return reply(201, 'SUCCESS', f'Akun {baru} "{nama_akun}" dibuat untuk barang {kode}',
                     item_code=kode, kode_akun=baru, nama_akun=nama_akun)
    finally:
        c.close()


# ---------- Validasi payload ----------
def _angka(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)

def validasi(c, p):
    if not isinstance(p.get('transaction_id'), str) or not p['transaction_id']:
        return 'transaction_id wajib diisi'
    if not isinstance(p.get('request_id'), str) or not p['request_id']:
        return 'request_id wajib diisi'
    if not re.fullmatch(r'\d{4}-\d{2}-\d{2}', str(p.get('tanggal_jurnal') or '')):
        return 'tanggal_jurnal harus berformat YYYY-MM-DD'
    lines = p.get('lines')
    if not isinstance(lines, list) or len(lines) < 2:
        return 'lines minimal 2 baris'
    d = k = 0
    for l in lines:
        l = l if isinstance(l, dict) else {}
        if not c.execute('SELECT 1 FROM coa WHERE kode_akun = ?', (l.get('kode_akun'),)).fetchone():
            return f'Akun tidak dikenal: {l.get("kode_akun")}'
        if not _angka(l.get('nilai_debit')) or not _angka(l.get('nilai_kredit')) or l['nilai_debit'] < 0 or l['nilai_kredit'] < 0:
            return 'nilai_debit/nilai_kredit harus angka ≥ 0'
        d += l['nilai_debit']
        k += l['nilai_kredit']
    if abs(d - k) > 0.01:
        return f'Jurnal tidak seimbang (debit {num(d)} ≠ kredit {num(k)})'
    return None


# ---------- Endpoint asinkron: terima data penjualan -> jurnal otomatis ----------
@app.post('/api/jurnal')
@auth
def jurnal_baru():
    p = body()
    c = koneksi()
    try:
        err = validasi(c, p)
        if err:
            return reply(422, 'REJECTED', err)
        # idempotency: tolak jika transaction_id ATAU request_id sudah pernah diproses
        ada = c.execute('SELECT h.no_jurnal, h.transaction_id, h.total_debit FROM idempotency_keys k '
                        'JOIN jurnal_header h ON h.no_jurnal = k.no_jurnal WHERE k.key IN (?,?) LIMIT 1',
                        (p['transaction_id'], p['request_id'])).fetchone()
        if ada:
            total = sum(l['nilai_debit'] for l in p['lines'])
            # kiriman ulang yang sama persis -> duplikat (aman dianggap sudah tercatat)
            if ada['transaction_id'] == p['transaction_id'] and abs(ada['total_debit'] - total) < 0.01:
                return reply(409, 'DUPLICATE', 'Duplikat ditolak, sudah tercatat sebagai ' + ada['no_jurnal'], no_jurnal=ada['no_jurnal'])
            # key sama tetapi isi berbeda -> bukan duplikat, tolak sebagai konflik
            return reply(422, 'CONFLICT', f'Key sudah dipakai {ada["no_jurnal"]} ({ada["transaction_id"]}, total {num(ada["total_debit"])}) dengan data berbeda')

        try:
            no = posting(c, 'JU', p['tanggal_jurnal'], p['transaction_id'], 'Penjualan ' + p['transaction_id'],
                         p['lines'], [p['transaction_id'], p['request_id']])
        except sqlite3.IntegrityError:
            return reply(409, 'DUPLICATE', 'Duplikat ditolak (transaction_id sudah tercatat)')
        except sqlite3.Error:
            return reply(500, 'ERROR', 'Gagal memposting jurnal')
        return reply(201, 'SUCCESS', f'Jurnal {no} diposting', no_jurnal=no)
    finally:
        c.close()


# ---------- Posting jurnal (atomik, nomor aman dari tabrakan) ----------
WIB = timezone(timedelta(hours=7))

def hari_ini():
    return datetime.now(WIB).date().isoformat()

def nomor(c, prefix):
    r = c.execute('SELECT MAX(CAST(SUBSTR(no_jurnal, ?) AS INTEGER)) FROM jurnal_header WHERE no_jurnal LIKE ?',
                  (len(prefix) + 2, prefix + '-%')).fetchone()[0]
    return '%s-%04d' % (prefix, (r or 0) + 1)

def posting(c, prefix, tanggal, tid, ket, lines, keys, jenis='PENJUALAN', ref=None, catatan=None):
    """Satu transaksi database: nomor dihitung di dalam kunci tulis sehingga dua permintaan bersamaan tidak bentrok."""
    t = waktu()
    c.execute('BEGIN IMMEDIATE')
    try:
        no = nomor(c, prefix)
        td = round(sum(l['nilai_debit'] for l in lines), 2)
        tk = round(sum(l['nilai_kredit'] for l in lines), 2)
        c.execute('INSERT INTO jurnal_header (no_jurnal,tanggal,transaction_id,keterangan,total_debit,total_kredit,status,dibuat,jenis,ref_jurnal,catatan) '
                  "VALUES (?,?,?,?,?,?,'POSTED',?,?,?,?)", (no, tanggal, tid, ket, td, tk, t, jenis, ref, catatan))
        c.executemany('INSERT INTO jurnal_detail (no_jurnal,kode_akun,nilai_debit,nilai_kredit) VALUES (?,?,?,?)',
                      [(no, l['kode_akun'], l['nilai_debit'], l['nilai_kredit']) for l in lines])
        c.executemany('INSERT INTO idempotency_keys VALUES (?,?,?)', [(k, no, t) for k in keys])
        if ref and jenis == 'PEMBALIK':
            c.execute("UPDATE jurnal_header SET status='VOID', ref_jurnal=? WHERE no_jurnal=?", (no, ref))
        c.commit()
        return no
    except Exception:
        c.rollback()
        raise

def buat_pembalik(c, h, alasan, tanggal=None, keys=()):
    """Jurnal pembalik: debit dan kredit ditukar, jurnal asal ditandai VOID (tidak pernah dihapus)."""
    lines = [{'kode_akun': d['kode_akun'], 'nilai_debit': d['nilai_kredit'], 'nilai_kredit': d['nilai_debit']}
             for d in c.execute('SELECT * FROM jurnal_detail WHERE no_jurnal = ? ORDER BY id', (h['no_jurnal'],))]
    ket = f'Pembalik {h["no_jurnal"]}' + (f': {alasan}' if alasan else '')
    return posting(c, 'JB', tanggal or hari_ini(), 'REV-' + h['no_jurnal'], ket[:200], lines,
                   ['REV-' + h['no_jurnal'], *keys], 'PEMBALIK', h['no_jurnal'], alasan or None)


# ---------- Endpoint service: pembatalan penjualan dari Sistem A ----------
@app.post('/api/jurnal/void')
@auth
def void_penjualan():
    p = body()
    tid, rid = p.get('transaction_id'), p.get('request_id')
    if not isinstance(tid, str) or not tid or not isinstance(rid, str) or not rid:
        return reply(422, 'REJECTED', 'transaction_id dan request_id wajib diisi')
    c = koneksi()
    try:
        h = c.execute("SELECT * FROM jurnal_header WHERE transaction_id = ? AND jenis = 'PENJUALAN'", (tid,)).fetchone()
        if not h:
            return reply(404, 'REJECTED', f'Jurnal penjualan {tid} tidak ditemukan')
        if h['status'] == 'VOID':
            return reply(409, 'DUPLICATE', f'{h["no_jurnal"]} sudah dibalik sebelumnya', no_jurnal=h['no_jurnal'], pembalik=h['ref_jurnal'])
        try:
            no = buat_pembalik(c, h, str(p.get('alasan') or 'Transaksi dibatalkan di kasir')[:120], keys=[rid])
        except sqlite3.Error:
            return reply(500, 'ERROR', 'Gagal membuat jurnal pembalik')
        return reply(201, 'SUCCESS', f'{h["no_jurnal"]} dibalik dengan {no}', no_jurnal=h['no_jurnal'], pembalik=no)
    finally:
        c.close()


# ---------- Util laporan ----------
NORMAL_DEBIT = {'Aset', 'Beban', 'Kontra Pendapatan'}
TIPE_VALID = ['Aset', 'Liabilitas', 'Ekuitas', 'Pendapatan', 'Kontra Pendapatan', 'Beban']
DIGIT_TIPE = {'1': ['Aset'], '2': ['Liabilitas'], '3': ['Ekuitas'], '4': ['Pendapatan', 'Kontra Pendapatan'], '5': ['Beban'], '6': ['Beban']}

def r2(n):
    return round(float(n or 0) + 0.0, 2)

def tgl_ok(s):
    try:
        datetime.strptime(str(s), '%Y-%m-%d')
        return True
    except ValueError:
        return False

def rentang():
    d, s = request.args.get('dari', ''), request.args.get('sampai', '')
    return (d if tgl_ok(d) else '0000-01-01'), (s if tgl_ok(s) else '9999-12-31')

def saldo_akun(c, dari, sampai):
    """{kode_akun: {nama, tipe, d, k, saldo}} untuk jurnal pada rentang tanggal (jurnal asal yang di-VOID ikut dihitung,
    karena pembaliknya meniadakan; hasil bersih tetap benar)."""
    out = {}
    for r in c.execute('SELECT * FROM coa ORDER BY kode_akun'):
        out[r['kode_akun']] = dict(kode_akun=r['kode_akun'], nama_akun=r['nama_akun'], tipe=r['tipe'], aktif=r['aktif'], d=0.0, k=0.0)
    for r in c.execute('SELECT d.kode_akun, SUM(d.nilai_debit) d, SUM(d.nilai_kredit) k FROM jurnal_detail d '
                       'JOIN jurnal_header h ON h.no_jurnal = d.no_jurnal WHERE h.tanggal BETWEEN ? AND ? GROUP BY d.kode_akun', (dari, sampai)):
        if r['kode_akun'] in out:
            out[r['kode_akun']]['d'], out[r['kode_akun']]['k'] = r2(r['d']), r2(r['k'])
    for a in out.values():
        a['saldo'] = r2(a['d'] - a['k'] if a['tipe'] in NORMAL_DEBIT else a['k'] - a['d'])
    return out

def jumlah(akun, *tipe):
    return r2(sum(a['saldo'] for a in akun.values() if a['tipe'] in tipe))

def jurnal_lengkap(c, rows):
    out = []
    for h in rows:
        d = dict(h)
        d['lines'] = [dict(x) for x in c.execute('SELECT * FROM jurnal_detail WHERE no_jurnal = ? ORDER BY id', (h['no_jurnal'],))]
        out.append(d)
    return out


# ---------- Jurnal (baca, manual, pembalik) ----------
@app.get('/api/jurnal')
@auth_ui
def daftar_jurnal():
    dari, sampai = rentang()
    q = str(request.args.get('q') or '').strip()
    jenis = request.args.get('jenis')
    sql, par = 'SELECT * FROM jurnal_header WHERE tanggal BETWEEN ? AND ?', [dari, sampai]
    if q:
        sql += ' AND (no_jurnal LIKE ? OR transaction_id LIKE ? OR keterangan LIKE ?)'
        par += [f'%{q}%'] * 3
    if jenis in ('PENJUALAN', 'MANUAL', 'PEMBALIK'):
        sql += ' AND jenis = ?'
        par.append(jenis)
    sql += ' ORDER BY tanggal DESC, no_jurnal DESC LIMIT 500'
    c = koneksi()
    try:
        return jsonify(jurnal_lengkap(c, c.execute(sql, par).fetchall()))
    finally:
        c.close()

@app.post('/api/jurnal/manual')
@auth_ui
def jurnal_manual():
    p = body()
    tanggal, ket = str(p.get('tanggal') or ''), str(p.get('keterangan') or '').strip()
    if not tgl_ok(tanggal):
        return jsonify(error='Tanggal tidak valid'), 422
    if not ket or len(ket) > 200:
        return jsonify(error='Keterangan wajib diisi (maksimal 200 karakter)'), 422
    lines = p.get('lines')
    if not isinstance(lines, list) or len(lines) < 2 or len(lines) > 30:
        return jsonify(error='Jurnal minimal 2 baris'), 422
    c = koneksi()
    try:
        bersih, d, k = [], 0.0, 0.0
        for l in lines:
            l = l if isinstance(l, dict) else {}
            a = c.execute('SELECT aktif FROM coa WHERE kode_akun = ?', (l.get('kode_akun'),)).fetchone()
            if not a or not a['aktif']:
                return jsonify(error=f'Akun tidak dikenal atau nonaktif: {l.get("kode_akun")}'), 422
            try:
                dv, kv = r2(l.get('nilai_debit') or 0), r2(l.get('nilai_kredit') or 0)
            except (TypeError, ValueError):
                return jsonify(error='Nilai debit/kredit harus angka'), 422
            if dv < 0 or kv < 0 or (dv > 0) == (kv > 0):
                return jsonify(error='Setiap baris harus punya salah satu saja: debit atau kredit (lebih dari 0)'), 422
            bersih.append({'kode_akun': l['kode_akun'], 'nilai_debit': dv, 'nilai_kredit': kv})
            d, k = d + dv, k + kv
        if abs(d - k) > 0.01:
            return jsonify(error=f'Jurnal tidak seimbang (debit {num(d)} ≠ kredit {num(k)})'), 422
        try:
            no = posting(c, 'JM', tanggal, 'MANUAL-%s' % datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S%f'),
                         ket, bersih, [], 'MANUAL')
        except sqlite3.Error:
            return jsonify(error='Gagal menyimpan jurnal'), 500
        return jsonify(message=f'Jurnal {no} diposting', no_jurnal=no), 201
    finally:
        c.close()

@app.post('/api/jurnal/<no>/pembalik')
@auth_ui
def pembalik_ui(no):
    alasan = str(body().get('alasan') or '').strip()[:120]
    if not alasan:
        return jsonify(error='Alasan pembalikan wajib diisi'), 422
    c = koneksi()
    try:
        h = c.execute('SELECT * FROM jurnal_header WHERE no_jurnal = ?', (no,)).fetchone()
        if not h:
            return jsonify(error='Jurnal tidak ditemukan'), 404
        if h['jenis'] == 'PEMBALIK' or h['status'] != 'POSTED':
            return jsonify(error='Jurnal ini tidak bisa dibalik (sudah dibalik atau memang jurnal pembalik)'), 409
        if h['jenis'] == 'PENJUALAN':
            return jsonify(error='Jurnal penjualan dibalik dari Sistem Kasir (menu Riwayat → Batalkan), supaya kedua sistem tetap sama'), 409
        try:
            nb = buat_pembalik(c, h, alasan)
        except sqlite3.Error:
            return jsonify(error='Gagal membuat jurnal pembalik'), 500
        return jsonify(message=f'{no} dibalik dengan {nb}', pembalik=nb), 201
    finally:
        c.close()


# ---------- Daftar akun ----------
@app.get('/api/coa')
@auth_ui
def daftar_coa():
    dari, sampai = rentang()
    c = koneksi()
    try:
        akun = saldo_akun(c, dari, sampai)
        pakai = {r[0] for r in c.execute('SELECT DISTINCT kode_akun FROM jurnal_detail')}
        return jsonify([{**a, 'dipakai': a['kode_akun'] in pakai,
                         'sistem': c.execute('SELECT sistem FROM coa WHERE kode_akun=?', (a['kode_akun'],)).fetchone()[0],
                         'saldo_normal': 'D' if a['tipe'] in NORMAL_DEBIT else 'K'} for a in akun.values()])
    finally:
        c.close()

@app.post('/api/coa')
@auth_ui
def tambah_akun():
    b = body()
    kode, nama, tipe = str(b.get('kode_akun') or '').strip(), str(b.get('nama_akun') or '').strip(), b.get('tipe')
    if not re.fullmatch(r'[1-6]\d{3}', kode):
        return jsonify(error='Kode akun harus 4 angka, diawali 1 sampai 6'), 422
    if kode.startswith('41'):
        return jsonify(error='Kode 41xx dicadangkan untuk akun pendapatan barang (dibuat otomatis dari Sistem Kasir)'), 422
    if tipe not in DIGIT_TIPE[kode[0]]:
        return jsonify(error='Kode %s harus bertipe %s' % (kode, ' atau '.join(DIGIT_TIPE[kode[0]]))), 422
    if not nama or len(nama) > 60:
        return jsonify(error='Nama akun wajib diisi (maksimal 60 karakter)'), 422
    c = koneksi()
    try:
        try:
            with c:
                c.execute('INSERT INTO coa (kode_akun,nama_akun,tipe,sistem) VALUES (?,?,?,0)', (kode, nama, tipe))
        except sqlite3.IntegrityError:
            return jsonify(error='Kode akun sudah dipakai'), 409
        return jsonify(message=f'Akun {kode} {nama} ditambahkan'), 201
    finally:
        c.close()

@app.put('/api/coa/<kode>')
@auth_ui
def ubah_akun(kode):
    b = body()
    c = koneksi()
    try:
        a = c.execute('SELECT * FROM coa WHERE kode_akun = ?', (kode,)).fetchone()
        if not a:
            return jsonify(error='Akun tidak ditemukan'), 404
        if a['sistem']:
            return jsonify(error='Akun sistem dikelola otomatis dan tidak bisa diubah di sini'), 403
        nama = str(b.get('nama_akun', a['nama_akun'])).strip()
        if not nama or len(nama) > 60:
            return jsonify(error='Nama akun wajib diisi (maksimal 60 karakter)'), 422
        aktif = a['aktif'] if b.get('aktif') is None else (1 if b.get('aktif') else 0)
        with c:
            c.execute('UPDATE coa SET nama_akun = ?, aktif = ? WHERE kode_akun = ?', (nama, aktif, kode))
        return jsonify(message='Akun diperbarui')
    finally:
        c.close()

@app.delete('/api/coa/<kode>')
@auth_ui
def hapus_akun(kode):
    c = koneksi()
    try:
        a = c.execute('SELECT * FROM coa WHERE kode_akun = ?', (kode,)).fetchone()
        if not a:
            return jsonify(error='Akun tidak ditemukan'), 404
        if a['sistem']:
            return jsonify(error='Akun sistem tidak boleh dihapus'), 403
        if c.execute('SELECT 1 FROM jurnal_detail WHERE kode_akun = ? LIMIT 1', (kode,)).fetchone():
            return jsonify(error='Akun sudah dipakai di jurnal. Nonaktifkan saja, jangan dihapus.'), 409
        with c:
            c.execute('DELETE FROM coa WHERE kode_akun = ?', (kode,))
        return jsonify(message='Akun dihapus')
    finally:
        c.close()


# ---------- Laporan ----------
@app.get('/api/laporan/ringkasan')
@auth_ui
def lap_ringkasan():
    dari, sampai = rentang()
    c = koneksi()
    try:
        akun = saldo_akun(c, dari, sampai)
        seluruh = saldo_akun(c, '0000-01-01', sampai)
        pend, dsk, beban = jumlah(akun, 'Pendapatan'), jumlah(akun, 'Kontra Pendapatan'), jumlah(akun, 'Beban')
        bersih = r2(pend - dsk)
        trx = c.execute("SELECT COUNT(*) FROM jurnal_header WHERE jenis='PENJUALAN' AND status='POSTED' AND tanggal BETWEEN ? AND ?", (dari, sampai)).fetchone()[0]
        # perbandingan dengan periode sebelumnya yang sama panjang
        delta = None
        if dari != '0000-01-01' and sampai != '9999-12-31':
            d0, d1 = date.fromisoformat(dari), date.fromisoformat(sampai)
            n = (d1 - d0).days + 1
            sebelum = saldo_akun(c, (d0 - timedelta(days=n)).isoformat(), (d0 - timedelta(days=1)).isoformat())
            lalu = r2(jumlah(sebelum, 'Pendapatan') - jumlah(sebelum, 'Kontra Pendapatan'))
            delta = {'sebelumnya': lalu, 'persen': round((bersih - lalu) / lalu * 100, 1) if lalu else None}
        harian = [dict(r) for r in c.execute(
            "SELECT h.tanggal, ROUND(SUM(CASE WHEN a.tipe IN ('Pendapatan','Kontra Pendapatan') THEN d.nilai_kredit - d.nilai_debit ELSE 0 END),2) penjualan, "
            "ROUND(SUM(CASE WHEN a.tipe = 'Beban' THEN d.nilai_debit - d.nilai_kredit ELSE 0 END),2) beban "
            'FROM jurnal_detail d JOIN jurnal_header h ON h.no_jurnal = d.no_jurnal JOIN coa a ON a.kode_akun = d.kode_akun '
            'WHERE h.tanggal BETWEEN ? AND ? GROUP BY h.tanggal ORDER BY h.tanggal', (dari, sampai))]
        top = sorted(({'kode_akun': a['kode_akun'], 'nama': a['nama_akun'].replace('Pendapatan ', '', 1), 'nilai': a['saldo']}
                      for a in akun.values() if a['tipe'] == 'Pendapatan' and a['saldo'] > 0), key=lambda x: -x['nilai'])[:6]
        metode = {'tunai': akun['1101']['d'] if '1101' in akun else 0, 'nontunai': akun['1102']['d'] if '1102' in akun else 0}
        return jsonify(dari=dari, sampai=sampai, pendapatan=pend, diskon=dsk, penjualan_bersih=bersih, beban=beban,
                       laba_bersih=r2(bersih - beban), ppn=akun['2201']['saldo'], transaksi=trx,
                       kas=seluruh['1101']['saldo'], bank=seluruh['1102']['saldo'], rata_rata=r2(bersih / trx) if trx else 0,
                       delta=delta, harian=harian, top=top, metode=metode,
                       terbaru=jurnal_lengkap(c, c.execute('SELECT * FROM jurnal_header ORDER BY dibuat DESC LIMIT 5').fetchall()))
    finally:
        c.close()

@app.get('/api/laporan/buku-besar')
@auth_ui
def lap_buku_besar():
    dari, sampai = rentang()
    kode = request.args.get('akun', '')
    c = koneksi()
    try:
        a = c.execute('SELECT * FROM coa WHERE kode_akun = ?', (kode,)).fetchone()
        if not a:
            return jsonify(error='Pilih akun terlebih dulu'), 404
        debit_normal = a['tipe'] in NORMAL_DEBIT
        awal = 0.0
        if dari != '0000-01-01':
            r = c.execute('SELECT COALESCE(SUM(d.nilai_debit),0) d, COALESCE(SUM(d.nilai_kredit),0) k FROM jurnal_detail d '
                          'JOIN jurnal_header h ON h.no_jurnal = d.no_jurnal WHERE d.kode_akun = ? AND h.tanggal < ?', (kode, dari)).fetchone()
            awal = r2(r['d'] - r['k'] if debit_normal else r['k'] - r['d'])
        saldo, td, tk, rows = awal, 0.0, 0.0, []
        for r in c.execute('SELECT h.tanggal, h.no_jurnal, h.keterangan, h.status, d.nilai_debit, d.nilai_kredit FROM jurnal_detail d '
                           'JOIN jurnal_header h ON h.no_jurnal = d.no_jurnal WHERE d.kode_akun = ? AND h.tanggal BETWEEN ? AND ? '
                           'ORDER BY h.tanggal, h.no_jurnal, d.id', (kode, dari, sampai)):
            saldo = r2(saldo + (r['nilai_debit'] - r['nilai_kredit'] if debit_normal else r['nilai_kredit'] - r['nilai_debit']))
            td, tk = td + r['nilai_debit'], tk + r['nilai_kredit']
            rows.append({**dict(r), 'saldo': saldo})
        return jsonify(akun=dict(a), saldo_normal='D' if debit_normal else 'K', saldo_awal=awal, rows=rows,
                       total_debit=r2(td), total_kredit=r2(tk), saldo_akhir=saldo)
    finally:
        c.close()

@app.get('/api/laporan/neraca-saldo')
@auth_ui
def lap_neraca_saldo():
    dari, sampai = rentang()
    c = koneksi()
    try:
        rows, D, K = [], 0.0, 0.0
        for a in saldo_akun(c, dari, sampai).values():
            net = r2(a['d'] - a['k'])
            deb, kre = (net, 0) if net > 0 else (0, -net)
            if a['d'] == 0 and a['k'] == 0 and not a['aktif']:
                continue
            rows.append({'kode_akun': a['kode_akun'], 'nama_akun': a['nama_akun'], 'tipe': a['tipe'], 'mutasi_debit': a['d'],
                         'mutasi_kredit': a['k'], 'saldo_debit': deb, 'saldo_kredit': kre})
            D, K = D + deb, K + kre
        return jsonify(rows=rows, total_debit=r2(D), total_kredit=r2(K), seimbang=abs(D - K) < 0.01)
    finally:
        c.close()

@app.get('/api/laporan/laba-rugi')
@auth_ui
def lap_laba_rugi():
    dari, sampai = rentang()
    c = koneksi()
    try:
        akun = saldo_akun(c, dari, sampai)
        pick = lambda *t: [{'kode_akun': a['kode_akun'], 'nama_akun': a['nama_akun'], 'nilai': a['saldo']}
                           for a in akun.values() if a['tipe'] in t and (a['saldo'] or a['d'] or a['k'])]
        pend, dsk, beban = pick('Pendapatan'), pick('Kontra Pendapatan'), pick('Beban')
        tp, td, tb = jumlah(akun, 'Pendapatan'), jumlah(akun, 'Kontra Pendapatan'), jumlah(akun, 'Beban')
        return jsonify(dari=dari, sampai=sampai, pendapatan=pend, total_pendapatan=tp, potongan=dsk, total_potongan=td,
                       penjualan_bersih=r2(tp - td), beban=beban, total_beban=tb, laba_bersih=r2(tp - td - tb))
    finally:
        c.close()

@app.get('/api/laporan/neraca')
@auth_ui
def lap_neraca():
    _, sampai = rentang()
    c = koneksi()
    try:
        akun = saldo_akun(c, '0000-01-01', sampai)
        pick = lambda t: [{'kode_akun': a['kode_akun'], 'nama_akun': a['nama_akun'], 'nilai': a['saldo']}
                          for a in akun.values() if a['tipe'] == t and (a['saldo'] or a['d'] or a['k'])]
        laba = r2(jumlah(akun, 'Pendapatan') - jumlah(akun, 'Kontra Pendapatan') - jumlah(akun, 'Beban'))
        aset, liab, ekt = pick('Aset'), pick('Liabilitas'), pick('Ekuitas')
        ta, tl, te = jumlah(akun, 'Aset'), jumlah(akun, 'Liabilitas'), r2(jumlah(akun, 'Ekuitas') + laba)
        return jsonify(sampai=sampai, aset=aset, total_aset=ta, liabilitas=liab, total_liabilitas=tl, ekuitas=ekt,
                       laba_berjalan=laba, total_ekuitas=te, seimbang=abs(ta - (tl + te)) < 0.01)
    finally:
        c.close()

@app.get('/api/logs')
@auth_ui
def daftar_log():
    try:
        n = max(1, min(500, int(request.args.get('limit', 100))))
    except ValueError:
        n = 100
    c = koneksi()
    try:
        return jsonify([dict(r) for r in c.execute('SELECT * FROM integration_logs ORDER BY id DESC LIMIT ?', (n,)).fetchall()])
    finally:
        c.close()

@app.after_request
def header_aman(r):
    r.headers.setdefault('X-Content-Type-Options', 'nosniff')
    r.headers.setdefault('X-Frame-Options', 'DENY')
    r.headers.setdefault('Referrer-Policy', 'same-origin')
    return r

@app.get('/health')
def health():
    c = koneksi()
    try:
        c.execute('SELECT 1').fetchone()
    finally:
        c.close()
    return jsonify(status='ok', sistem='akuntansi')

@app.get('/')
def beranda():
    return app.send_static_file('index.html')

@app.errorhandler(Exception)
def galat(e):
    if isinstance(e, HTTPException):
        return jsonify(error={404: 'Tidak ditemukan'}.get(e.code, e.description)), e.code
    app.logger.exception(e)
    return jsonify(error='Terjadi kesalahan di server'), 500


if __name__ == '__main__':
    print(f'Sistem Akuntansi (Python/Flask) berjalan di http://localhost:{PORT}')
    try:
        from waitress import serve                      # server siap production (Windows dan Linux)
        # di belakang proxy hosting, header X-Forwarded-For harus diteruskan agar IP asli pengunjung terbaca
        lewat_proxy = {'clear_untrusted_proxy_headers': False} if (PROD or os.environ.get('TRUST_PROXY')) else {}
        serve(app, host=HOST, port=PORT, threads=8, **lewat_proxy)
    except ImportError:
        app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8080))) # cadangan: server pengembangan Flask
