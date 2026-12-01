const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');

const PORT = Number(process.env.PORT || 8080);
const JWT_SECRET = process.env.JWT_SECRET;
const DB_FILE = process.env.DB_FILE || './gilam-pro.sqlite';
const ORIGIN = process.env.ALLOWED_ORIGIN || '*';
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error('JWT_SECRET must be set and at least 32 characters.');
  process.exit(1);
}
const db = new Database(DB_FILE);
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 username TEXT PRIMARY KEY, name TEXT NOT NULL, password_hash TEXT NOT NULL,
 role TEXT NOT NULL, branch_id TEXT, active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
 collection TEXT NOT NULL, record_key TEXT NOT NULL, branch_id TEXT,
 payload TEXT NOT NULL, updated_at TEXT NOT NULL,
 PRIMARY KEY(collection, record_key)
);
CREATE TABLE IF NOT EXISTS audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL,
 action TEXT NOT NULL, collection TEXT, record_key TEXT,
 created_at TEXT NOT NULL
);
`);

const adminUsername=process.env.ADMIN_USERNAME;
const adminPassword=process.env.ADMIN_PASSWORD;

if(adminUsername && adminPassword){
  const existing=db.prepare('SELECT username FROM users WHERE username=?').get(adminUsername);
  const passwordHash=bcrypt.hashSync(adminPassword,12);

  if(existing){
    db.prepare('UPDATE users SET password_hash=?, active=1 WHERE username=?')
      .run(passwordHash,adminUsername);
  } else {
    db.prepare('INSERT INTO users(username,name,password_hash,role,branch_id,created_at) VALUES(?,?,?,?,?,?)')
      .run(adminUsername,process.env.ADMIN_NAME||'Bosh direktor',passwordHash,'director',null,new Date().toISOString());
  }
}
const app = express();
// This app currently uses inline <script> code and onclick handlers in public/index.html.
// Keep Helmet's other protections, but disable CSP until the frontend uses nonces/hashes.
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: ORIGIN === '*' ? true : ORIGIN.split(',').map(x=>x.trim()) }));
app.use(express.json({limit:'2mb'}));
app.use(express.static('public'));
const allowedCollections = new Set(['orders','customers','cash','debts','prices','branches','production','driverJobs','driverSettlements','attendance','payroll','bonuses','payAdjustments','payRuns']);
const roles = new Set(['director','admin','operator','cashier','driver','worker','branch_manager']);
const now = () => new Date().toISOString();

function auth(req,res,next){
  const h=req.headers.authorization||'';
  const token=h.startsWith('Bearer ')?h.slice(7):'';
  try { req.user=jwt.verify(token,JWT_SECRET); next(); }
  catch { res.status(401).json({error:'Kirish muddati tugagan yoki token noto‘g‘ri'}); }
}
function canAccessBranch(user, branchId){
  return user.role==='director' || (branchId||'branch-1')===(user.branchId||'branch-1');
}
function audit(user,action,collection=null,key=null){
  db.prepare('INSERT INTO audit(username,action,collection,record_key,created_at) VALUES(?,?,?,?,?)')
    .run(user.username,action,collection,key,now());
}
app.get('/health',(req,res)=>res.json({ok:true,service:'GILAM PRO API',time:now()}));

app.post('/api/auth/login',(req,res)=>{
  const {username,password}=req.body||{};
  if(!username||!password)return res.status(400).json({error:'Login va parol kerak'});
  const user=db.prepare('SELECT * FROM users WHERE username=? AND active=1').get(String(username));
  if(!user||!bcrypt.compareSync(String(password),user.password_hash))return res.status(401).json({error:'Login yoki parol noto‘g‘ri'});
  const token=jwt.sign({username:user.username,name:user.name,role:user.role,branchId:user.branch_id},JWT_SECRET,{expiresIn:'12h'});
  audit({username:user.username},'login');
  res.json({token,user:{username:user.username,name:user.name,role:user.role,branchId:user.branch_id}});
});

app.post('/api/users',auth,(req,res)=>{
  if(!['director','admin'].includes(req.user.role))return res.status(403).json({error:'Ruxsat yo‘q'});
  const {username,name,password,role,branchId}=req.body||{};
  if(!username||!name||!password||String(password).length<10||!roles.has(role))return res.status(400).json({error:'Xodim ma’lumotlari noto‘g‘ri; parol kamida 10 belgi bo‘lsin'});
  if(req.user.role!=='director'&&!canAccessBranch(req.user,branchId))return res.status(403).json({error:'Filialga ruxsat yo‘q'});
  try{
    db.prepare('INSERT INTO users(username,name,password_hash,role,branch_id,created_at) VALUES(?,?,?,?,?,?)')
      .run(username,name,bcrypt.hashSync(password,12),role,branchId||'branch-1',now());
    audit(req.user,'user.create','users',username);
    res.status(201).json({ok:true,username});
  }catch(e){res.status(409).json({error:'Login band yoki ma’lumot saqlanmadi'});}
});

app.get('/api/sync',auth,(req,res)=>{
  const since=String(req.query.since||'1970-01-01T00:00:00.000Z');
  const rows=db.prepare('SELECT collection,record_key,branch_id,payload,updated_at FROM records WHERE updated_at>? ORDER BY updated_at').all(since);
  const visible=rows.filter(r=>allowedCollections.has(r.collection)&&canAccessBranch(req.user,r.branch_id));
  res.json({serverTime:now(),records:visible.map(r=>({collection:r.collection,key:r.record_key,branchId:r.branch_id,updatedAt:r.updated_at,data:JSON.parse(r.payload)}))});
});

app.post('/api/sync',auth,(req,res)=>{
  const records=req.body?.records;
  if(!Array.isArray(records)||records.length>1000)return res.status(400).json({error:'records massivini tekshiring (maksimum 1000)'});
  const put=db.prepare(`INSERT INTO records(collection,record_key,branch_id,payload,updated_at) VALUES(?,?,?,?,?)
    ON CONFLICT(collection,record_key) DO UPDATE SET branch_id=excluded.branch_id,payload=excluded.payload,updated_at=excluded.updated_at
    WHERE excluded.updated_at >= records.updated_at`);
  const accepted=[];
  const tx=db.transaction(items=>{
    for(const item of items){
      if(!allowedCollections.has(item.collection)||!item.key||!item.data||typeof item.data!=='object')continue;
      const branchId=item.branchId||item.data.branchId||'branch-1';
      if(!canAccessBranch(req.user,branchId))continue;
      const updatedAt=item.updatedAt||item.data.updatedAt||now();
      put.run(item.collection,String(item.key),branchId,JSON.stringify(item.data),updatedAt);
      accepted.push({collection:item.collection,key:String(item.key)});
      audit(req.user,'sync.upsert',item.collection,String(item.key));
    }
  });
  tx(records);
  res.json({ok:true,accepted:accepted.length,serverTime:now()});
});

app.get('/api/audit',auth,(req,res)=>{
  if(req.user.role!=='director')return res.status(403).json({error:'Faqat direktor'});
  const rows=db.prepare('SELECT username,action,collection,record_key,created_at FROM audit ORDER BY id DESC LIMIT 500').all();
  res.json({records:rows});
});

app.use((err,req,res,next)=>{
  console.error(err);
  res.status(500).json({error:'Serverda ichki xatolik'});
});
app.listen(PORT,()=>console.log(`GILAM PRO API listening on ${PORT}`));
