require('dotenv').config();
const express = require('express');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const fs = require('fs');
const path = require('path');

const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL === 'true' ? { rejectUnauthorized: true } : undefined });
const PORT = Number(process.env.PORT || 3000);
const BANKS = [
  { code: 'NEON', name: 'Neon' }, { code: 'BV', name: 'Banco BV' },
  { code: 'C6', name: 'C6 Bank' }, { code: 'PAN', name: 'Banco PAN' },
  { code: 'BMG', name: 'BMG' }, { code: 'HAPPY', name: 'Happy' },
  { code: 'CREFAZ', name: 'Crefaz' }
];

function encryptionKey() {
  const value = process.env.DATA_ENCRYPTION_KEY || '';
  if (!/^[a-fA-F0-9]{64}$/.test(value)) throw new Error('DATA_ENCRYPTION_KEY deve conter 64 caracteres hexadecimais (32 bytes).');
  return Buffer.from(value, 'hex');
}
function encrypt(value) {
  if (!value) return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(String(value), 'utf8'), cipher.final()]);
  return [iv.toString('hex'), cipher.getAuthTag().toString('hex'), encrypted.toString('hex')].join(':');
}
function decrypt(value) {
  if (!value) return null;
  const [ivHex, tagHex, dataHex] = value.split(':');
  const decipher = crypto.createDecipheriv('aes-256-gcm', encryptionKey(), Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(dataHex, 'hex')), decipher.final()]).toString('utf8');
}
function cpfDigits(value) { return String(value || '').replace(/\D/g, ''); }
function validCpf(value) {
  const cpf = cpfDigits(value);
  if (cpf.length !== 11 || /^(\d)\1{10}$/.test(cpf)) return false;
  for (let t = 9; t < 11; t++) { let sum = 0; for (let i = 0; i < t; i++) sum += Number(cpf[i]) * ((t + 1) - i); const digit = (sum * 10) % 11 % 10; if (digit !== Number(cpf[t])) return false; }
  return true;
}
function cpfIndex(value) {
  const key = process.env.DATA_ENCRYPTION_KEY || '';
  if (!/^[a-fA-F0-9]{64}$/.test(key)) throw new Error('Chave de criptografia não configurada.');
  return crypto.createHmac('sha256', Buffer.from(key, 'hex')).update(cpfDigits(value)).digest('hex');
}
function safeUser(row) { return { id: row.id, name: row.name, email: row.email, role: row.role }; }
async function audit(userId, action, entityType = null, entityId = null) {
  await pool.query('INSERT INTO audit_logs(user_id, action, entity_type, entity_id) VALUES($1,$2,$3,$4)', [userId, action, entityType, entityId]);
}
function requireAuth(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: 'Faça login para continuar.' });
  next();
}
function requireAdmin(req, res, next) {
  if (req.session.user?.role !== 'admin') return res.status(403).json({ error: 'Apenas administradores podem realizar esta ação.' });
  next();
}

app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'"], scriptSrc: ["'self'"], imgSrc: ["'self'", 'data:'], connectSrc: ["'self'"] } } }));
app.use(express.json({ limit: '32kb' }));
app.use(session({
  store: new PgSession({ pool, tableName: 'user_sessions', createTableIfMissing: true }),
  name: 'np.sid', secret: process.env.SESSION_SECRET || 'development-only-change-this-secret',
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 8 * 60 * 60 * 1000 }
}));
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Muitas tentativas. Aguarde 15 minutos.' } });

app.get('/api/health', (_req, res) => res.json({ ok: true, app: 'Nossa Promotora CLT Multibancos', version: '0.1.0' }));
app.post('/api/login', loginLimiter, async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const result = await pool.query('SELECT * FROM users WHERE email=$1 AND active=TRUE', [email]);
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ error: 'E-mail ou senha inválidos.' });
    req.session.regenerate(async err => {
      if (err) return next(err);
      req.session.user = safeUser(user);
      await audit(user.id, 'login');
      res.json({ user: safeUser(user) });
    });
  } catch (err) { next(err); }
});
app.post('/api/logout', requireAuth, async (req, res) => {
  await audit(req.session.user.id, 'logout');
  req.session.destroy(() => res.json({ ok: true }));
});
app.get('/api/me', requireAuth, (req, res) => res.json({ user: req.session.user }));
app.get('/api/banks', requireAuth, (_req, res) => res.json({ banks: BANKS.map(b => ({ ...b, integration: 'pending' })) }));

app.get('/api/dashboard', requireAuth, async (req, res, next) => {
  try {
    const [clients, consultations, users] = await Promise.all([
      pool.query('SELECT COUNT(*)::int AS count FROM clients'),
      pool.query('SELECT COUNT(*)::int AS count FROM consultations'),
      req.session.user.role === 'admin' ? pool.query('SELECT COUNT(*)::int AS count FROM users WHERE active=TRUE') : Promise.resolve({ rows: [{ count: null }] })
    ]);
    res.json({ clients: clients.rows[0].count, consultations: consultations.rows[0].count, users: users.rows[0].count });
  } catch (err) { next(err); }
});
app.get('/api/clients', requireAuth, async (req, res, next) => {
  try {
    const result = await pool.query(`SELECT c.id,c.name,c.cpf_cipher,c.birth_date_cipher,c.created_at,u.name AS seller
      FROM clients c LEFT JOIN users u ON u.id=c.created_by ORDER BY c.created_at DESC LIMIT 200`);
    res.json({ clients: result.rows.map(r => ({ id: r.id, name: r.name, cpf: decrypt(r.cpf_cipher), birthDate: decrypt(r.birth_date_cipher), createdAt: r.created_at, seller: r.seller })) });
  } catch (err) { next(err); }
});
app.post('/api/clients', requireAuth, async (req, res, next) => {
  try {
    const name = String(req.body.name || '').trim();
    const cpf = cpfDigits(req.body.cpf);
    const birthDate = String(req.body.birthDate || '').trim();
    if (name.length < 3 || !validCpf(cpf)) return res.status(400).json({ error: 'Informe nome e CPF válido.' });
    if (!req.body.consent) return res.status(400).json({ error: 'Confirme que o cliente autorizou o tratamento dos dados para esta finalidade.' });
    const result = await pool.query('INSERT INTO clients(name,cpf_cipher,cpf_hash,birth_date_cipher,created_by) VALUES($1,$2,$3,$4,$5) RETURNING id,name,created_at', [name, encrypt(cpf), cpfIndex(cpf), birthDate ? encrypt(birthDate) : null, req.session.user.id]);
    await audit(req.session.user.id, 'client_created', 'client', result.rows[0].id);
    res.status(201).json({ client: result.rows[0] });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'Este CPF já está cadastrado.' });
    next(err);
  }
});

// MVP: registra a solicitação e retorna "integração pendente". Não simula aprovação nem consulta bancos.
app.post('/api/consultations', requireAuth, async (req, res, next) => {
  const clientId = Number(req.body.clientId);
  if (!Number.isInteger(clientId) || clientId <= 0 || req.body.consent !== true) return res.status(400).json({ error: 'Selecione um cliente e confirme a autorização específica para a consulta.' });
  const client = await pool.query('SELECT id FROM clients WHERE id=$1', [clientId]);
  if (!client.rowCount) return res.status(404).json({ error: 'Cliente não encontrado.' });
  const db = await pool.connect();
  try {
    await db.query('BEGIN');
    const consultation = await db.query('INSERT INTO consultations(client_id,requested_by,consent_confirmed) VALUES($1,$2,TRUE) RETURNING id,created_at', [clientId, req.session.user.id]);
    for (const bank of BANKS) {
      await db.query('INSERT INTO consultation_results(consultation_id,bank_code,status,message) VALUES($1,$2,$3,$4)', [consultation.rows[0].id, bank.code, 'INTEGRATION_PENDING', 'Integração oficial ainda não configurada; nenhuma consulta foi enviada a este banco.']);
    }
    await db.query('COMMIT');
    await audit(req.session.user.id, 'consultation_created', 'consultation', consultation.rows[0].id);
    res.status(201).json({ consultation: { id: consultation.rows[0].id, createdAt: consultation.rows[0].created_at }, results: BANKS.map(b => ({ bank: b.name, status: 'INTEGRATION_PENDING', message: 'Integração oficial pendente' })) });
  } catch (err) { await db.query('ROLLBACK'); next(err); }
  finally { db.release(); }
});
app.get('/api/consultations', requireAuth, async (req, res, next) => {
  try {
    const result = await pool.query(`SELECT q.id,q.created_at,c.name AS client,u.name AS seller,
      json_agg(json_build_object('bank',r.bank_code,'status',r.status,'message',r.message) ORDER BY r.bank_code) AS results
      FROM consultations q JOIN clients c ON c.id=q.client_id JOIN users u ON u.id=q.requested_by
      LEFT JOIN consultation_results r ON r.consultation_id=q.id
      GROUP BY q.id,c.name,u.name ORDER BY q.created_at DESC LIMIT 100`);
    res.json({ consultations: result.rows });
  } catch (err) { next(err); }
});
app.get('/api/users', requireAuth, requireAdmin, async (_req, res, next) => {
  try { const r = await pool.query('SELECT id,name,email,role,active,created_at FROM users ORDER BY created_at DESC'); res.json({ users: r.rows }); }
  catch (err) { next(err); }
});
app.post('/api/users', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const name = String(req.body.name || '').trim(); const email = String(req.body.email || '').trim().toLowerCase(); const password = String(req.body.password || '');
    if (name.length < 2 || !/^\S+@\S+\.\S+$/.test(email) || password.length < 12) return res.status(400).json({ error: 'Informe nome, e-mail válido e senha com pelo menos 12 caracteres.' });
    const hash = await bcrypt.hash(password, 12);
    const r = await pool.query("INSERT INTO users(name,email,password_hash,role) VALUES($1,$2,$3,'seller') RETURNING id,name,email,role,active", [name,email,hash]);
    await audit(req.session.user.id, 'seller_created', 'user', r.rows[0].id);
    res.status(201).json({ user: r.rows[0] });
  } catch (err) { if (err.code === '23505') return res.status(409).json({ error: 'Este e-mail já está cadastrado.' }); next(err); }
});

app.use(express.static(path.join(__dirname, 'public')));
app.use((err, _req, res, _next) => { console.error(err); res.status(500).json({ error: 'Erro interno. Verifique os logs do servidor.' }); });

async function init() {
  if (!process.env.DATABASE_URL) throw new Error('Configure DATABASE_URL.');
  if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) throw new Error('Configure SESSION_SECRET com pelo menos 32 caracteres.');
  encryptionKey();
  await pool.query(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));
  const count = await pool.query('SELECT COUNT(*)::int AS count FROM users');
  if (count.rows[0].count === 0) {
    const name = process.env.ADMIN_NAME || 'Administrador';
    const email = String(process.env.ADMIN_EMAIL || '').toLowerCase();
    const password = process.env.ADMIN_PASSWORD || '';
    if (!email || password.length < 12) throw new Error('Defina ADMIN_EMAIL e ADMIN_PASSWORD (mínimo 12 caracteres) para criar o administrador inicial.');
    await pool.query("INSERT INTO users(name,email,password_hash,role) VALUES($1,$2,$3,'admin')", [name,email,await bcrypt.hash(password,12)]);
    console.log(`Administrador inicial criado: ${email}. Altere a senha após o primeiro acesso.`);
  }
  app.listen(PORT, () => console.log(`Nossa Promotora rodando na porta ${PORT}`));
}
init().catch(err => { console.error(err); process.exit(1); });
