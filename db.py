"""Basis data Sistem B (Akuntansi): SQLite, terpisah dari basis data kasir (MySQL).
Database lama tetap bisa dipakai: kolom dan akun baru ditambahkan otomatis (migrasi aman, tanpa menghapus data)."""
import os, sqlite3

DB_FILE = os.environ.get('DB_FILE', 'akuntansi.db')
_dir = os.path.dirname(os.path.abspath(DB_FILE))
if _dir and not os.path.isdir(_dir):
    os.makedirs(_dir, exist_ok=True)

SKEMA = """
CREATE TABLE IF NOT EXISTS coa (            -- akun perkiraan
  kode_akun TEXT PRIMARY KEY, nama_akun TEXT NOT NULL, tipe TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS item_akun (      -- pemetaan item_code (kode barang kasir) -> akun pendapatan
  item_code TEXT PRIMARY KEY, kode_akun TEXT NOT NULL REFERENCES coa(kode_akun)
);
CREATE TABLE IF NOT EXISTS jurnal_header (
  no_jurnal TEXT PRIMARY KEY, tanggal TEXT NOT NULL,
  transaction_id TEXT NOT NULL UNIQUE, keterangan TEXT NOT NULL,
  total_debit REAL NOT NULL, total_kredit REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'POSTED', dibuat TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jurnal_detail (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  no_jurnal TEXT NOT NULL REFERENCES jurnal_header(no_jurnal),
  kode_akun TEXT NOT NULL, nilai_debit REAL NOT NULL, nilai_kredit REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS idempotency_keys ( -- transaction_id dan request_id yang sudah diproses
  key TEXT PRIMARY KEY, no_jurnal TEXT NOT NULL, dibuat TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS integration_logs ( -- semua percobaan kirim, berhasil maupun gagal
  id INTEGER PRIMARY KEY AUTOINCREMENT, waktu TEXT NOT NULL,
  method TEXT, endpoint TEXT, transaction_id TEXT, request_id TEXT,
  status_code INTEGER, hasil TEXT, pesan TEXT, payload TEXT
);
"""

# kolom tambahan (ditambahkan ke database lama bila belum ada)
KOLOM_BARU = {
    'coa': [('aktif', 'INTEGER NOT NULL DEFAULT 1'), ('sistem', 'INTEGER NOT NULL DEFAULT 0')],
    'jurnal_header': [('jenis', "TEXT NOT NULL DEFAULT 'PENJUALAN'"),   # PENJUALAN | MANUAL | PEMBALIK
                      ('ref_jurnal', 'TEXT'),                           # jurnal asal (untuk PEMBALIK) / pembalik (untuk VOID)
                      ('catatan', 'TEXT')],                             # alasan pembalikan
}
INDEKS = [
    'CREATE INDEX IF NOT EXISTS ix_detail_jurnal ON jurnal_detail(no_jurnal)',
    'CREATE INDEX IF NOT EXISTS ix_detail_akun ON jurnal_detail(kode_akun)',
    'CREATE INDEX IF NOT EXISTS ix_header_tgl ON jurnal_header(tanggal)',
]

# (kode, nama, tipe, sistem)
AKUN_DASAR = [
    ('1101', 'Kas', 'Aset', 1), ('1102', 'Bank / QRIS', 'Aset', 1),
    ('2201', 'Hutang PPN', 'Liabilitas', 1),
    ('3101', 'Modal Pemilik', 'Ekuitas', 0),
    ('4901', 'Diskon Penjualan', 'Kontra Pendapatan', 1),
    ('5101', 'Pembelian Barang Dagang', 'Beban', 0),
    ('6101', 'Beban Gaji', 'Beban', 0), ('6102', 'Beban Listrik dan Air', 'Beban', 0),
    ('6103', 'Beban Sewa', 'Beban', 0), ('6104', 'Beban Perlengkapan', 'Beban', 0),
    ('6105', 'Beban Lain-lain', 'Beban', 0),
]
BARANG_AWAL = [('BRG-001', 'Pendapatan Kopi Susu 250ml', '4101'), ('BRG-002', 'Pendapatan Roti Coklat', '4102'),
               ('BRG-003', 'Pendapatan Air Mineral 600ml', '4103'), ('BRG-004', 'Pendapatan Mie Instan', '4104')]

def koneksi():
    c = sqlite3.connect(DB_FILE, timeout=10)
    c.row_factory = sqlite3.Row
    return c

def init_db():
    c = koneksi()
    c.execute('PRAGMA journal_mode = WAL')
    c.executescript(SKEMA)
    for tabel, kolom in KOLOM_BARU.items():
        ada = {r['name'] for r in c.execute(f'PRAGMA table_info({tabel})')}
        for nama, ddl in kolom:
            if nama not in ada:
                c.execute(f'ALTER TABLE {tabel} ADD COLUMN {nama} {ddl}')
    for q in INDEKS:
        c.execute(q)
    if c.execute('SELECT COUNT(*) FROM coa').fetchone()[0] == 0:       # instalasi baru
        c.executemany('INSERT INTO coa (kode_akun,nama_akun,tipe,sistem) VALUES (?,?,?,1)',
                      [(k, n, 'Pendapatan') for _, n, k in BARANG_AWAL])
        c.executemany('INSERT INTO item_akun VALUES (?,?)', [(i, k) for i, _, k in BARANG_AWAL])
    c.executemany('INSERT OR IGNORE INTO coa (kode_akun,nama_akun,tipe,sistem) VALUES (?,?,?,?)', AKUN_DASAR)
    c.execute("UPDATE coa SET sistem = 1 WHERE kode_akun IN ('1101','1102','2201','4901') OR kode_akun GLOB '41[0-9][0-9]'")
    c.commit()
    c.close()
