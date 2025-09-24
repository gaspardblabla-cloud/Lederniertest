// SwiftTalk — Render (split files) — v2
import fs from "fs";
import path from "path";
import http from "http";
import express from "express";
import cookieParser from "cookie-parser";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import { Server as SocketIOServer } from "socket.io";
import { v4 as uuidv4 } from "uuid";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = process.env.PORT || 3000;
const HOST = "0.0.0.0";

// Writable storage on Render
const DATA_DIR = process.env.DATA_DIR || "/tmp";
const DATA_FILE = path.join(DATA_DIR, "swifttalk-data.json");
const JWT_SECRET = process.env.JWT_SECRET || "dev-secret-change-me";
try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch {}

class DataStore {
  constructor(file) {
    this.file = file;
    this.data = { users: [], rooms: [], room_members: [], messages: [] };
    this.load();
  }
  load() {
    try {
      if (fs.existsSync(this.file)) {
        const raw = fs.readFileSync(this.file, "utf-8");
        this.data = JSON.parse(raw || "{}");
        if (!this.data.users) this.data = { users: [], rooms: [], room_members: [], messages: [] };
      } else { this.save(); }
      console.log("[DataStore] Loaded from", this.file);
    } catch (e) { console.error("[DataStore] Load error:", e); this.save(); }
  }
  save() {
    try {
      const tmp = this.file + ".tmp";
      fs.writeFileSync(tmp, JSON.stringify(this.data, null, 2), "utf-8");
      fs.renameSync(tmp, this.file);
    } catch (e) { console.error("[DataStore] Save error:", e); }
  }
  getUserByEmail(email){ return this.data.users.find(u=>u.email===email)||null; }
  getUserByUsername(username){ return this.data.users.find(u=>u.username===username)||null; }
  getUserById(id){ return this.data.users.find(u=>u.id===id)||null; }
  insertUser(u){ this.data.users.push(u); this.save(); return u; }
  searchUsers(q){ const Q=q.toLowerCase(); return this.data.users.filter(u=>u.username.toLowerCase().includes(Q)||u.email.toLowerCase().includes(Q)).slice(0,15).map(u=>({id:u.id,email:u.email,username:u.username,created_at:u.created_at})); }
  insertRoom(r){ this.data.rooms.push(r); this.save(); return r; }
  listPublicRooms(){ return this.data.rooms.filter(r=>!!r.is_public).sort((a,b)=>b.created_at.localeCompare(a.created_at)).map(r=>({...r,creator_username:this.getUserById(r.created_by)?.username||"?"})); }
  listRoomsForUser(uid){ const ids=new Set(this.data.room_members.filter(m=>m.user_id===uid).map(m=>m.room_id)); return this.data.rooms.filter(r=>ids.has(r.id)).sort((a,b)=>b.created_at.localeCompare(a.created_at)).map(r=>({...r,creator_username:this.getUserById(r.created_by)?.username||"?"})); }
  joinRoom(uid,rid){ const exists=this.data.room_members.find(m=>m.user_id===uid&&m.room_id===rid); if(!exists){ this.data.room_members.push({user_id:uid,room_id:rid,joined_at:new Date().toISOString()}); this.save(); } }
  isMember(uid,rid){ return !!this.data.room_members.find(m=>m.user_id===uid&&m.room_id===rid); }
  getRoom(rid){ return this.data.rooms.find(r=>r.id===rid)||null; }
  insertMessage(m){ this.data.messages.push(m); this.save(); return m; }
  getRoomMessages(rid,limit=100,offset=0){ return this.data.messages.filter(m=>m.room_id===rid).sort((a,b)=>a.created_at.localeCompare(b.created_at)).slice(offset,offset+limit).map(m=>({...m,from_username:this.getUserById(m.from_user_id)?.username||"?",to_username:m.to_user_id?(this.getUserById(m.to_user_id)?.username||"?"):null})); }
  getDMs(a,b,limit=100,offset=0){ const arr=this.data.messages.filter(m=>(m.from_user_id===a&&m.to_user_id===b)||(m.from_user_id===b&&m.to_user_id===a)).sort((x,y)=>x.created_at.localeCompare(y.created_at)); return arr.slice(offset,offset+limit).map(m=>({...m,from_username:this.getUserById(m.from_user_id)?.username||"?",to_username:this.getUserById(m.to_user_id)?.username||"?"})); }
}
const store = new DataStore(DATA_FILE);

const app = express();
const server = http.createServer(app);
const io = new SocketIOServer(server, { cors: { origin: "*" } });

app.use(express.json({ limit: "2mb" }));
app.use(cookieParser());

// Serve static UI
app.use(express.static(path.join(__dirname, "public")));
app.get("/healthz", (_req,res)=>res.status(200).send("ok"));

// Helpers
const nowISO = ()=> new Date().toISOString();
const toUserPublic = (u)=> ({ id:u.id, email:u.email, username:u.username, created_at:u.created_at });
const signToken = (u)=> jwt.sign({ uid:u.id, username:u.username, email:u.email }, JWT_SECRET, { expiresIn:"30d" });
function auth(req,res,next){ const token=req.cookies?.token; if(!token) return res.status(401).json({ error:"Auth required" }); try{ req.user=jwt.verify(token, JWT_SECRET); next(); }catch{ return res.status(401).json({ error:"Invalid token" }); }}

// Auth
app.post("/api/auth/register", async (req,res)=>{
  try{
    const { email, username, password } = req.body||{};
    if(!email||!username||!password) return res.status(400).json({ error:"email, username, password required" });
    if(store.getUserByEmail(email.trim().toLowerCase())) return res.status(400).json({ error:"Email déjà utilisé" });
    if(store.getUserByUsername(username.trim())) return res.status(400).json({ error:"Pseudo déjà pris" });
    const id = uuidv4(); const pass_hash = await bcrypt.hash(password, 10);
    const user = { id, email:email.trim().toLowerCase(), username:username.trim(), pass_hash, created_at:nowISO() };
    store.insertUser(user);
    const token = signToken(user);
    res.cookie("token", token, { httpOnly:true, sameSite:"lax", maxAge:1000*60*60*24*30 });
    res.json({ user: toUserPublic(user) });
  }catch{ res.status(500).json({ error:"Register failed" }); }
});
app.post("/api/auth/login", async (req,res)=>{
  const { emailOrUsername, password } = req.body||{};
  if(!emailOrUsername||!password) return res.status(400).json({ error:"emailOrUsername and password required" });
  let user = store.getUserByEmail(emailOrUsername.trim().toLowerCase()); if(!user) user = store.getUserByUsername(emailOrUsername.trim());
  if(!user) return res.status(401).json({ error:"Invalid credentials" });
  const ok = await bcrypt.compare(password, user.pass_hash); if(!ok) return res.status(401).json({ error:"Invalid credentials" });
  const token = signToken(user);
  res.cookie("token", token, { httpOnly:true, sameSite:"lax", maxAge:1000*60*60*24*30 });
  res.json({ user: toUserPublic(user) });
});
app.post("/api/auth/logout", (_req,res)=>{ res.clearCookie("token"); res.json({ ok:true }); });
app.get("/api/me", auth, (req,res)=>{ const u = store.getUserById(req.user.uid); res.json({ user: toUserPublic(u) }); });

// Rooms & messages
app.get("/api/users/search", auth, (req,res)=>{ const q=(req.query.q||"").trim(); res.json({ users: q? store.searchUsers(q): [] }); });
app.get("/api/rooms/public", auth, (_req,res)=> res.json({ rooms: store.listPublicRooms() }));
app.get("/api/rooms/mine", auth, (req,res)=> res.json({ rooms: store.listRoomsForUser(req.user.uid) }));
app.post("/api/rooms", auth, (req,res)=>{ const { name, is_public=true } = req.body||{}; if(!name) return res.status(400).json({ error:"name required" }); const room={ id:uuidv4(), name:String(name).trim(), is_public:!!is_public, created_by:req.user.uid, created_at:nowISO() }; store.insertRoom(room); store.joinRoom(req.user.uid, room.id); res.json({ room }); });
app.post("/api/rooms/join", auth, (req,res)=>{ const { room_id } = req.body||{}; const room=store.getRoom(room_id); if(!room) return res.status(404).json({ error:"Room not found" }); store.joinRoom(req.user.uid, room_id); res.json({ ok:true }); });
app.get("/api/messages/room", auth, (req,res)=>{ const { room_id, limit=100, offset=0 }=req.query; const room=store.getRoom(room_id); if(!room) return res.status(404).json({ error:"Room not found" }); if(!room.is_public && !store.isMember(req.user.uid, room_id)) return res.status(403).json({ error:"Not a member" }); res.json({ messages: store.getRoomMessages(room_id, Number(limit), Number(offset)) }); });
app.get("/api/messages/dm", auth, (req,res)=>{ const { with_user_id, limit=100, offset=0 }=req.query; if(!with_user_id) return res.status(400).json({ error:"with_user_id required" }); res.json({ messages: store.getDMs(req.user.uid, with_user_id, Number(limit), Number(offset)) }); });
app.post("/api/messages/send", auth, (req,res)=>{ const { content, room_id, to_user_id }=req.body||{}; if(!content || (!room_id && !to_user_id)) return res.status(400).json({ error:"content and (room_id or to_user_id) required" }); if(room_id){ const room=store.getRoom(room_id); if(!room) return res.status(404).json({ error:"Room not found" }); if(!room.is_public && !store.isMember(req.user.uid, room_id)) return res.status(403).json({ error:"Not a member" }); } else { const toUser=store.getUserById(to_user_id); if(!toUser) return res.status(404).json({ error:"Recipient not found" }); } const message={ id:uuidv4(), room_id:room_id||null, from_user_id:req.user.uid, to_user_id:to_user_id||null, content:String(content).slice(0,5000), created_at:nowISO() }; store.insertMessage(message); if(room_id) io.to(`room:${room_id}`).emit("message:new", message); else { io.to(`user:${to_user_id}`).emit("message:new", message); io.to(`user:${req.user.uid}`).emit("message:new", message); } res.json({ message }); });

// Sockets
io.use((socket,next)=>{ try{ const cookie=socket.request.headers.cookie||""; const token=cookie.split(";").map(s=>s.trim()).find(s=>s.startsWith("token="))?.split("=")[1]; if(!token) return next(new Error("Auth required")); socket.user=jwt.verify(token, JWT_SECRET); next(); }catch{ next(new Error("Invalid token")); }});
io.on("connection",(socket)=>{
  const user = socket.user;
  socket.join(`user:${user.uid}`);
  socket.on("room:join", ({room_id})=>{ if(room_id) socket.join(`room:${room_id}`); });
  socket.on("room:leave", ({room_id})=>{ if(room_id) socket.leave(`room:${room_id}`); });
  socket.on("message:send", ({content,room_id,to_user_id})=>{
    if(!content || (!room_id && !to_user_id)) return;
    if(room_id){ const room=store.getRoom(room_id); if(!room) return; if(!room.is_public && !store.isMember(user.uid, room_id)) return; }
    else { if(!store.getUserById(to_user_id)) return; }
    const msg={ id:uuidv4(), room_id:room_id||null, from_user_id:user.uid, to_user_id:to_user_id||null, content:String(content).slice(0,5000), created_at:nowISO() };
    store.insertMessage(msg);
    if(room_id) io.to(`room:${room_id}`).emit("message:new", msg);
    else { io.to(`user:${to_user_id}`).emit("message:new", msg); io.to(`user:${user.uid}`).emit("message:new", msg); }
  });
});

server.listen(PORT, HOST, ()=>{
  console.log("SwiftTalk v2 listening on", HOST+":"+PORT);
  console.log("Data file:", DATA_FILE);
});
