const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const rateLimit = require('express-rate-limit');
const Database = require('better-sqlite3');
const http = require('http');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'snapverse-dev-secret';

const db = new Database('snapverse.db');
db.pragma('journal_mode = WAL');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  profile_picture TEXT DEFAULT '',
  bio TEXT DEFAULT '',
  verified_badge INTEGER DEFAULT 0,
  followers_count INTEGER DEFAULT 0,
  following_count INTEGER DEFAULT 0,
  notifications_enabled INTEGER DEFAULT 1,
  email_verified INTEGER DEFAULT 0,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS verification_tokens (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS password_reset_tokens (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS follows (
  follower_id INTEGER NOT NULL,
  following_id INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(follower_id, following_id)
);
CREATE TABLE IF NOT EXISTS posts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  media_url TEXT,
  media_type TEXT,
  caption TEXT DEFAULT '',
  hashtags TEXT DEFAULT '',
  like_count INTEGER DEFAULT 0,
  comment_count INTEGER DEFAULT 0,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS likes (
  user_id INTEGER NOT NULL,
  post_id INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(user_id, post_id)
);
CREATE TABLE IF NOT EXISTS comments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  post_id INTEGER NOT NULL,
  parent_id INTEGER,
  text TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender_id INTEGER NOT NULL,
  receiver_id INTEGER NOT NULL,
  text TEXT DEFAULT '',
  image_url TEXT DEFAULT '',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  actor_id INTEGER NOT NULL,
  type TEXT NOT NULL,
  ref_id INTEGER,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  read INTEGER DEFAULT 0
);
`);

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, path.join(__dirname, 'uploads')),
  filename: (_req, file, cb) => cb(null, `${Date.now()}-${file.originalname.replace(/\s+/g, '-')}`)
});
const upload = multer({ storage });

app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));
app.use(express.static(path.join(__dirname, 'public')));

const authLimiter = rateLimit({ windowMs: 60_000, max: 20 });
app.use('/api/auth', authLimiter);
app.use('/api', rateLimit({ windowMs: 10_000, max: 100 }));

const usernameRegex = /^[A-Za-z0-9_]{3,20}$/;
const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function signToken(user) {
  return jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
}

function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

function createNotification(userId, actorId, type, refId = null) {
  const target = db.prepare('SELECT notifications_enabled FROM users WHERE id=?').get(userId);
  if (!target || !target.notifications_enabled) return;
  const info = db.prepare('INSERT INTO notifications (user_id, actor_id, type, ref_id) VALUES (?, ?, ?, ?)').run(userId, actorId, type, refId);
  const notif = db.prepare(`SELECT n.*, u.username as actor_username FROM notifications n JOIN users u ON n.actor_id=u.id WHERE n.id=?`).get(info.lastInsertRowid);
  io.to(`user:${userId}`).emit('notification:new', notif);
}

app.post('/api/auth/signup', (req, res) => {
  const { username, email, password } = req.body;
  if (!usernameRegex.test(username || '')) return res.status(400).json({ error: 'Username must be 3-20 chars and only letters/numbers/_' });
  if (!emailRegex.test(email || '')) return res.status(400).json({ error: 'Invalid email' });
  if (!password || password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 chars' });

  try {
    const hash = bcrypt.hashSync(password, 10);
    const info = db.prepare('INSERT INTO users (username,email,password_hash) VALUES (?,?,?)').run(username, email, hash);
    const token = jwt.sign({ userId: info.lastInsertRowid, type: 'verify' }, JWT_SECRET, { expiresIn: '1d' });
    db.prepare('INSERT INTO verification_tokens (token,user_id) VALUES (?,?)').run(token, info.lastInsertRowid);
    return res.json({ message: 'Account created. Verify email before login.', verification_link: `/api/auth/verify-email?token=${token}` });
  } catch (e) {
    return res.status(400).json({ error: e.message.includes('UNIQUE') ? 'Username or email already in use' : 'Failed signup' });
  }
});

app.get('/api/auth/verify-email', (req, res) => {
  const { token } = req.query;
  const record = db.prepare('SELECT * FROM verification_tokens WHERE token=?').get(token);
  if (!record) return res.status(400).send('Invalid token');
  db.prepare('UPDATE users SET email_verified=1 WHERE id=?').run(record.user_id);
  db.prepare('DELETE FROM verification_tokens WHERE token=?').run(token);
  res.send('Email verified. You can log in now.');
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!user || !bcrypt.compareSync(password || '', user.password_hash)) return res.status(400).json({ error: 'Invalid credentials' });
  if (!user.email_verified) return res.status(403).json({ error: 'Verify email before login' });
  const token = signToken(user);
  res.json({ token, user: { id: user.id, username: user.username, email: user.email, profile_picture: user.profile_picture, bio: user.bio } });
});

app.post('/api/auth/google', (req, res) => {
  const { email, username } = req.body;
  if (!emailRegex.test(email || '')) return res.status(400).json({ error: 'Invalid email' });
  const safeUsername = (username || email.split('@')[0]).replace(/[^A-Za-z0-9_]/g, '_').slice(0, 20);
  let user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!user) {
    const candidate = safeUsername.length >= 3 ? safeUsername : `user_${Date.now().toString().slice(-6)}`;
    db.prepare('INSERT INTO users (username,email,password_hash,email_verified,verified_badge) VALUES (?,?,?,?,?)')
      .run(candidate, email, bcrypt.hashSync(jwt.sign({ t: Date.now() }, JWT_SECRET), 4), 1, 1);
    user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  }
  const token = signToken(user);
  res.json({ token, user });
});

app.post('/api/auth/forgot-password', (req, res) => {
  const { email } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!user) return res.json({ message: 'If email exists, reset link sent.' });
  const token = jwt.sign({ userId: user.id, type: 'reset' }, JWT_SECRET, { expiresIn: '30m' });
  db.prepare('INSERT INTO password_reset_tokens (token,user_id) VALUES (?,?)').run(token, user.id);
  res.json({ message: 'Reset link generated', reset_link: `/api/auth/reset-password?token=${token}` });
});

app.post('/api/auth/reset-password', (req, res) => {
  const { token, password } = req.body;
  if (!password || password.length < 6) return res.status(400).json({ error: 'Password too short' });
  const record = db.prepare('SELECT * FROM password_reset_tokens WHERE token=?').get(token);
  if (!record) return res.status(400).json({ error: 'Invalid token' });
  db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(bcrypt.hashSync(password, 10), record.user_id);
  db.prepare('DELETE FROM password_reset_tokens WHERE token=?').run(token);
  res.json({ message: 'Password updated' });
});

app.get('/api/me', auth, (req, res) => {
  const user = db.prepare('SELECT id,username,email,profile_picture,bio,verified_badge,followers_count,following_count,created_at,notifications_enabled FROM users WHERE id=?').get(req.user.id);
  res.json(user);
});

app.put('/api/me', auth, upload.single('profile_picture'), (req, res) => {
  const { bio, username } = req.body;
  const current = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  let newUsername = current.username;
  if (username && username !== current.username) {
    if (!usernameRegex.test(username)) return res.status(400).json({ error: 'Invalid username format' });
    const exists = db.prepare('SELECT id FROM users WHERE username=? AND id!=?').get(username, req.user.id);
    if (exists) return res.status(400).json({ error: 'Username already taken' });
    newUsername = username;
  }
  const pic = req.file ? `/uploads/${req.file.filename}` : current.profile_picture;
  db.prepare('UPDATE users SET username=?,bio=?,profile_picture=? WHERE id=?').run(newUsername, bio ?? current.bio, pic, req.user.id);
  res.json(db.prepare('SELECT id,username,email,profile_picture,bio,followers_count,following_count FROM users WHERE id=?').get(req.user.id));
});

app.post('/api/me/password', auth, (req, res) => {
  const { currentPassword, newPassword } = req.body;
  if (!newPassword || newPassword.length < 6) return res.status(400).json({ error: 'Password too short' });
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  if (!bcrypt.compareSync(currentPassword || '', user.password_hash)) return res.status(400).json({ error: 'Current password incorrect' });
  db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(bcrypt.hashSync(newPassword, 10), req.user.id);
  res.json({ message: 'Password changed' });
});

app.put('/api/me/notifications', auth, (req, res) => {
  const { enabled } = req.body;
  db.prepare('UPDATE users SET notifications_enabled=? WHERE id=?').run(enabled ? 1 : 0, req.user.id);
  res.json({ enabled: !!enabled });
});

app.get('/api/users/search', auth, (req, res) => {
  const q = (req.query.q || '').toString();
  const rows = db.prepare('SELECT id,username,profile_picture,bio FROM users WHERE username LIKE ? LIMIT 20').all(`${q}%`);
  res.json(rows);
});

app.get('/api/users/:id', auth, (req, res) => {
  const id = Number(req.params.id);
  const user = db.prepare('SELECT id,username,profile_picture,bio,followers_count,following_count,verified_badge,created_at FROM users WHERE id=?').get(id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  const posts = db.prepare('SELECT * FROM posts WHERE user_id=? ORDER BY created_at DESC').all(id);
  const isFollowing = !!db.prepare('SELECT 1 FROM follows WHERE follower_id=? AND following_id=?').get(req.user.id, id);
  res.json({ user, posts, isFollowing });
});

app.post('/api/users/:id/follow', auth, (req, res) => {
  const target = Number(req.params.id);
  if (target === req.user.id) return res.status(400).json({ error: 'Cannot follow yourself' });
  const existing = db.prepare('SELECT 1 FROM follows WHERE follower_id=? AND following_id=?').get(req.user.id, target);
  if (existing) {
    db.prepare('DELETE FROM follows WHERE follower_id=? AND following_id=?').run(req.user.id, target);
    db.prepare('UPDATE users SET following_count=following_count-1 WHERE id=? AND following_count>0').run(req.user.id);
    db.prepare('UPDATE users SET followers_count=followers_count-1 WHERE id=? AND followers_count>0').run(target);
    return res.json({ following: false });
  }
  db.prepare('INSERT INTO follows (follower_id,following_id) VALUES (?,?)').run(req.user.id, target);
  db.prepare('UPDATE users SET following_count=following_count+1 WHERE id=?').run(req.user.id);
  db.prepare('UPDATE users SET followers_count=followers_count+1 WHERE id=?').run(target);
  createNotification(target, req.user.id, 'follow', req.user.id);
  res.json({ following: true });
});

app.post('/api/posts', auth, upload.single('media'), (req, res) => {
  const media_url = req.file ? `/uploads/${req.file.filename}` : null;
  const media_type = req.file ? (req.file.mimetype.startsWith('video') ? 'video' : 'image') : null;
  const { caption = '' } = req.body;
  const hashtags = (caption.match(/#[A-Za-z0-9_]+/g) || []).join(',');
  const info = db.prepare('INSERT INTO posts (user_id,media_url,media_type,caption,hashtags) VALUES (?,?,?,?,?)')
    .run(req.user.id, media_url, media_type, caption, hashtags);
  const post = db.prepare('SELECT p.*, u.username, u.profile_picture FROM posts p JOIN users u ON p.user_id=u.id WHERE p.id=?').get(info.lastInsertRowid);
  res.json(post);
});

app.delete('/api/posts/:id', auth, (req, res) => {
  const id = Number(req.params.id);
  const post = db.prepare('SELECT * FROM posts WHERE id=?').get(id);
  if (!post) return res.status(404).json({ error: 'Post not found' });
  if (post.user_id !== req.user.id) return res.status(403).json({ error: 'Forbidden' });
  db.prepare('DELETE FROM posts WHERE id=?').run(id);
  db.prepare('DELETE FROM likes WHERE post_id=?').run(id);
  db.prepare('DELETE FROM comments WHERE post_id=?').run(id);
  res.json({ message: 'Deleted' });
});

app.get('/api/feed', auth, (req, res) => {
  const offset = Number(req.query.offset || 0);
  const limit = Math.min(20, Number(req.query.limit || 10));
  const rows = db.prepare(`
  SELECT p.*, u.username, u.profile_picture,
    EXISTS(SELECT 1 FROM likes l WHERE l.post_id=p.id AND l.user_id=?) as liked,
    EXISTS(SELECT 1 FROM follows f WHERE f.follower_id=? AND f.following_id=p.user_id) as from_following,
    ((julianday('now') - julianday(p.created_at)) * -1) + (p.like_count*0.2) + (p.comment_count*0.3) as score
  FROM posts p
  JOIN users u ON p.user_id=u.id
  ORDER BY from_following DESC, score DESC, p.created_at DESC
  LIMIT ? OFFSET ?`).all(req.user.id, req.user.id, limit, offset);
  res.json(rows);
});

app.post('/api/posts/:id/like', auth, (req, res) => {
  const postId = Number(req.params.id);
  const liked = db.prepare('SELECT 1 FROM likes WHERE user_id=? AND post_id=?').get(req.user.id, postId);
  const post = db.prepare('SELECT * FROM posts WHERE id=?').get(postId);
  if (!post) return res.status(404).json({ error: 'Post not found' });
  if (liked) {
    db.prepare('DELETE FROM likes WHERE user_id=? AND post_id=?').run(req.user.id, postId);
    db.prepare('UPDATE posts SET like_count=like_count-1 WHERE id=? AND like_count>0').run(postId);
    const count = db.prepare('SELECT like_count FROM posts WHERE id=?').get(postId).like_count;
    io.emit(`post:${postId}:likes`, { postId, like_count: count });
    return res.json({ liked: false, like_count: count });
  }
  db.prepare('INSERT INTO likes (user_id,post_id) VALUES (?,?)').run(req.user.id, postId);
  db.prepare('UPDATE posts SET like_count=like_count+1 WHERE id=?').run(postId);
  const count = db.prepare('SELECT like_count FROM posts WHERE id=?').get(postId).like_count;
  io.emit(`post:${postId}:likes`, { postId, like_count: count });
  if (post.user_id !== req.user.id) createNotification(post.user_id, req.user.id, 'like', postId);
  res.json({ liked: true, like_count: count });
});

app.get('/api/posts/:id/comments', auth, (req, res) => {
  const postId = Number(req.params.id);
  const comments = db.prepare(`SELECT c.*, u.username FROM comments c JOIN users u ON c.user_id=u.id WHERE c.post_id=? ORDER BY c.created_at ASC`).all(postId);
  res.json(comments);
});

app.post('/api/posts/:id/comments', auth, (req, res) => {
  const postId = Number(req.params.id);
  const { text, parent_id = null } = req.body;
  if (!text || !text.trim()) return res.status(400).json({ error: 'Comment required' });
  const info = db.prepare('INSERT INTO comments (user_id,post_id,parent_id,text) VALUES (?,?,?,?)').run(req.user.id, postId, parent_id, text.trim());
  db.prepare('UPDATE posts SET comment_count=comment_count+1 WHERE id=?').run(postId);
  const comment = db.prepare('SELECT c.*, u.username FROM comments c JOIN users u ON c.user_id=u.id WHERE c.id=?').get(info.lastInsertRowid);
  io.emit(`post:${postId}:comment:new`, comment);
  const post = db.prepare('SELECT user_id FROM posts WHERE id=?').get(postId);
  if (post && post.user_id !== req.user.id) createNotification(post.user_id, req.user.id, 'comment', postId);
  res.json(comment);
});

app.delete('/api/comments/:id', auth, (req, res) => {
  const id = Number(req.params.id);
  const comment = db.prepare('SELECT * FROM comments WHERE id=?').get(id);
  if (!comment) return res.status(404).json({ error: 'Not found' });
  if (comment.user_id !== req.user.id) return res.status(403).json({ error: 'Forbidden' });
  db.prepare('DELETE FROM comments WHERE id=?').run(id);
  db.prepare('UPDATE posts SET comment_count=comment_count-1 WHERE id=? AND comment_count>0').run(comment.post_id);
  res.json({ message: 'Deleted' });
});

app.get('/api/chats/:userId', auth, (req, res) => {
  const other = Number(req.params.userId);
  const messages = db.prepare(`SELECT * FROM messages WHERE (sender_id=? AND receiver_id=?) OR (sender_id=? AND receiver_id=?) ORDER BY created_at ASC`).all(req.user.id, other, other, req.user.id);
  res.json(messages);
});

app.post('/api/chats/:userId', auth, upload.single('image'), (req, res) => {
  const receiver = Number(req.params.userId);
  const text = req.body.text || '';
  const image = req.file ? `/uploads/${req.file.filename}` : '';
  if (!text && !image) return res.status(400).json({ error: 'Message content required' });
  const info = db.prepare('INSERT INTO messages (sender_id,receiver_id,text,image_url) VALUES (?,?,?,?)').run(req.user.id, receiver, text, image);
  const msg = db.prepare('SELECT * FROM messages WHERE id=?').get(info.lastInsertRowid);
  io.to(`user:${receiver}`).emit('chat:new', msg);
  io.to(`user:${req.user.id}`).emit('chat:new', msg);
  res.json(msg);
});

app.get('/api/notifications', auth, (req, res) => {
  const rows = db.prepare(`SELECT n.*, u.username as actor_username, u.profile_picture as actor_picture FROM notifications n JOIN users u ON n.actor_id=u.id WHERE n.user_id=? ORDER BY n.created_at DESC LIMIT 50`).all(req.user.id);
  res.json(rows);
});

app.post('/api/notifications/read', auth, (req, res) => {
  db.prepare('UPDATE notifications SET read=1 WHERE user_id=?').run(req.user.id);
  res.json({ ok: true });
});

const onlineUsers = new Set();
io.use((socket, next) => {
  const token = socket.handshake.auth?.token;
  if (!token) return next(new Error('unauthorized'));
  try {
    socket.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    next(new Error('unauthorized'));
  }
});

io.on('connection', (socket) => {
  const userId = socket.user.id;
  socket.join(`user:${userId}`);
  onlineUsers.add(userId);
  io.emit('presence:update', { userId, online: true, lastSeen: new Date().toISOString() });

  socket.on('disconnect', () => {
    onlineUsers.delete(userId);
    io.emit('presence:update', { userId, online: false, lastSeen: new Date().toISOString() });
  });
});

app.get('/api/presence/:userId', auth, (req, res) => {
  const userId = Number(req.params.userId);
  res.json({ userId, online: onlineUsers.has(userId), lastSeen: new Date().toISOString() });
});

app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

server.listen(PORT, () => {
  if (!fs.existsSync(path.join(__dirname, 'uploads'))) fs.mkdirSync(path.join(__dirname, 'uploads'));
  console.log(`Snapverse running on http://localhost:${PORT}`);
});
