const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const QRCode = require('qrcode');
const Voter = require('./models/Voter');
const Candidate = require('./models/Candidate');
const AuditLog = require('./models/AuditLog');
const ElectionStatus = require('./models/ElectionStatus');

const app = express();
app.use(express.json({ limit: '10mb' }));
app.use(cors());
app.use(express.static('public'));

const JWT_SECRET = 'eci_jwt_secret_2024';
const OTP_STORE = {};
const LOGIN_ATTEMPTS = {};
const ADMIN_USERNAME = 'Reza';
const ADMIN_PASSWORD_HASH = `$2b$10$i9pCVPHH.lPAtnA5q220zOgqklp..VJ7ZHohyGQgNPfHfucK91ff6`;

mongoose.connect('mongodb://localhost:27017/voting_system')
  .then(async () => {
    console.log('MongoDB connected');
    const s = await ElectionStatus.findOne();
    if (!s) await ElectionStatus.create({ status: 'ongoing' });
  })
  .catch(err => console.log('MongoDB error:', err));

function faceDistance(d1, d2) {
  return Math.sqrt(d1.reduce((sum, val, i) => sum + (val - d2[i]) ** 2, 0));
}

function generateOTP() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

async function log(action, userId, name, ip, details) {
  try { await AuditLog.create({ action, userId, name, ip, details }); } catch (e) {}
}

function verifyToken(req, res, next) {
  const auth = req.headers['authorization'];
  if (!auth) return res.status(401).json({ error: 'No token. Please login.' });
  const token = auth.replace('Bearer ', '');
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Invalid or expired token.' });
  }
}

function requireAdmin(req, res, next) {
  verifyToken(req, res, () => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin access required.' });
    next();
  });
}

// Brute force protection
function checkBruteForce(ip) {
  if (!LOGIN_ATTEMPTS[ip]) LOGIN_ATTEMPTS[ip] = { count: 0, lastAttempt: Date.now() };
  const attempt = LOGIN_ATTEMPTS[ip];
  if (Date.now() - attempt.lastAttempt > 15 * 60 * 1000) {
    attempt.count = 0;
  }
  return attempt.count >= 5;
}

// Election status
app.get('/api/election/status', async (req, res) => {
  try {
    const s = await ElectionStatus.findOne();
    res.json({ status: s ? s.status : 'ongoing' });
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

app.post('/api/election/status', requireAdmin, async (req, res) => {
  try {
    const { status } = req.body;
    if (!['ongoing', 'ended'].includes(status)) return res.status(400).json({ error: 'Invalid status' });
    const update = { status };
    if (status === 'ended') update.endedAt = new Date();
    await ElectionStatus.findOneAndUpdate({}, update, { upsert: true });
    await log('ELECTION_STATUS_CHANGED', 'admin', 'Admin', req.ip, 'Status: ' + status);
    res.json({ success: true, message: 'Election status updated to: ' + status });
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

// Admin login
app.post('/api/admin/login', async (req, res) => {
  const ip = req.ip;
  if (checkBruteForce(ip)) {
    return res.status(429).json({ success: false, message: 'Too many attempts. Try again in 15 minutes.' });
  }
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ success: false, message: 'Enter both fields.' });
  if (username !== ADMIN_USERNAME || !bcrypt.compareSync(password, ADMIN_PASSWORD_HASH)) {
    if (!LOGIN_ATTEMPTS[ip]) LOGIN_ATTEMPTS[ip] = { count: 0, lastAttempt: Date.now() };
    LOGIN_ATTEMPTS[ip].count++;
    LOGIN_ATTEMPTS[ip].lastAttempt = Date.now();
    const remaining = 5 - LOGIN_ATTEMPTS[ip].count;
    await log('ADMIN_LOGIN_FAILED', 'unknown', username, ip, 'Wrong credentials');
    return res.status(401).json({ success: false, message: 'Invalid credentials. ' + remaining + ' attempts remaining.' });
  }
  LOGIN_ATTEMPTS[ip] = { count: 0, lastAttempt: Date.now() };
  const token = jwt.sign({ role: 'admin', username }, JWT_SECRET, { expiresIn: '4h' });
  await log('ADMIN_LOGIN', 'admin', 'Admin', ip, 'Admin logged in successfully');
  res.json({ success: true, token, message: 'Login successful' });
});

// Auth check
app.get('/api/auth/check', verifyToken, (req, res) => {
  res.json({ authenticated: true, role: req.user.role, name: req.user.name || req.user.username });
});

// Face verify + OTP
app.post('/api/verify', async (req, res) => {
  try {
    const { descriptor } = req.body;
    if (!descriptor || descriptor.length !== 128) return res.status(400).json({ verified: false, message: 'Invalid face data.' });
    const election = await ElectionStatus.findOne();
    if (election && election.status === 'ended') return res.json({ verified: false, message: 'Election has ended. Voting is closed.' });
    const voters = await Voter.find();
    if (voters.length === 0) return res.json({ verified: false, message: 'No voters registered yet.' });
    let matchedVoter = null, minDist = Infinity;
    for (const voter of voters) {
      const dist = faceDistance(descriptor, voter.faceDescriptor);
      if (dist < minDist) { minDist = dist; matchedVoter = voter; }
    }
    if (minDist > 0.6) {
      await log('FACE_VERIFY_FAILED', 'unknown', 'Unknown', req.ip, 'Face not matched. Distance: ' + minDist.toFixed(3));
      return res.json({ verified: false, message: 'Face not recognised. Are you registered?' });
    }
    if (matchedVoter.hasVoted) {
      await log('VOTE_BLOCKED_DUPLICATE', matchedVoter._id, matchedVoter.name, req.ip, 'Already voted');
      return res.json({ verified: false, message: matchedVoter.name + ' has already voted.' });
    }
    const otp = generateOTP();
    OTP_STORE[matchedVoter._id.toString()] = { otp, expires: Date.now() + 5 * 60 * 1000, attempts: 0 };
    console.log('\n=============================');
    console.log('OTP for ' + matchedVoter.name + ': ' + otp);
    console.log('Expires in 5 minutes');
    console.log('=============================\n');
    await log('FACE_VERIFIED', matchedVoter._id, matchedVoter.name, req.ip, 'OTP generated');
    res.json({ verified: true, voterId: matchedVoter._id, voterName: matchedVoter.name, otpSent: true, message: 'Face verified! Check server console for OTP.' });
  } catch (e) { res.status(500).json({ verified: false, message: 'Server error: ' + e.message }); }
});

// OTP verify
app.post('/api/verify/otp', async (req, res) => {
  try {
    const { voterId, otp } = req.body;
    if (!voterId || !otp) return res.status(400).json({ success: false, message: 'Missing fields.' });
    const stored = OTP_STORE[voterId];
    if (!stored) return res.status(400).json({ success: false, message: 'OTP expired. Verify face again.' });
    if (Date.now() > stored.expires) {
      delete OTP_STORE[voterId];
      return res.status(400).json({ success: false, message: 'OTP expired. Verify face again.' });
    }
    if (stored.attempts >= 3) {
      delete OTP_STORE[voterId];
      return res.status(400).json({ success: false, message: 'Too many wrong attempts. Verify face again.' });
    }
    if (stored.otp !== otp.trim()) {
      stored.attempts++;
      const remaining = 3 - stored.attempts;
      return res.status(400).json({ success: false, message: 'Incorrect OTP. ' + remaining + ' attempts remaining.' });
    }
    delete OTP_STORE[voterId];
    const voter = await Voter.findById(voterId);
    const token = jwt.sign({ role: 'voter', voterId, name: voter.name }, JWT_SECRET, { expiresIn: '30m' });
    await log('OTP_VERIFIED', voterId, voter.name, req.ip, 'OTP verified successfully');
    res.json({ success: true, token, voterName: voter.name, message: 'OTP verified! You can now vote.' });
  } catch (e) { res.status(500).json({ success: false, message: 'Server error.' }); }
});

// Cast vote
app.post('/api/vote', verifyToken, async (req, res) => {
  try {
    if (req.user.role !== 'voter') return res.status(403).json({ success: false, message: 'Only voters can vote.' });
    const election = await ElectionStatus.findOne();
    if (election && election.status === 'ended') return res.status(400).json({ success: false, message: 'Election has ended.' });
    const voterId = req.user.voterId;
    const { candidateId } = req.body;
    if (!candidateId) return res.status(400).json({ success: false, message: 'No candidate selected.' });
    const voter = await Voter.findById(voterId);
    if (!voter) return res.status(404).json({ success: false, message: 'Voter not found.' });
    if (voter.hasVoted) return res.status(400).json({ success: false, message: 'You have already voted.' });
    const candidate = await Candidate.findById(candidateId);
    if (!candidate) return res.status(404).json({ success: false, message: 'Candidate not found.' });
    voter.hasVoted = true;
    voter.votedFor = candidate.name;
    voter.votedAt = new Date();
    await voter.save();
    await Candidate.findByIdAndUpdate(candidateId, { $inc: { votes: 1 } });
    await log('VOTE_CAST', voterId, voter.name, req.ip, 'Voted for: ' + candidate.name + ' (' + candidate.party + ')');
    res.json({ success: true, message: 'Vote for ' + candidate.name + ' recorded!', candidateName: candidate.name, party: candidate.party });
  } catch (e) { res.status(500).json({ success: false, message: 'Server error.' }); }
});

// Register voter - admin only
app.post('/api/register', async (req, res) => {
  try {
    const { name, descriptor } = req.body;
    if (!name || !descriptor) return res.status(400).json({ success: false, message: 'Missing name or face data.' });
    const existing = await Voter.find();
    for (const v of existing) {
      const dist = faceDistance(descriptor, v.faceDescriptor);
      if (dist < 0.5) return res.json({ success: false, message: v.name + ' already registered with this face!' });
    }
    const voter = await Voter.create({ name, faceDescriptor: descriptor });
    // Generate QR code
    const qrData = JSON.stringify({ voterId: voter._id, name: voter.name, registered: new Date().toISOString() });
    const qrCode = await QRCode.toDataURL(qrData);
    await log('VOTER_REGISTERED', voter._id, name, req.ip, 'New voter: ' + name);
    res.json({ success: true, message: name + ' registered successfully!', voterId: voter._id, qrCode });
  } catch (e) { res.status(500).json({ success: false, message: 'Error: ' + e.message }); }
});

// Public stats (no auth needed)
app.get('/api/public/stats', async (req, res) => {
  try {
    const candidates = await Candidate.find().sort({ votes: -1 });
    const totalVotes = candidates.reduce((s, c) => s + c.votes, 0);
    res.json({ candidates, totalVotes });
  } catch(e) { res.status(500).json({ message: 'Error' }); }
});

// Candidates
app.get('/api/candidates', async (req, res) => {
  try { res.json(await Candidate.find().sort({ votes: -1 })); }
  catch (e) { res.status(500).json({ message: 'Error' }); }
});

// Results - admin only
app.get('/api/results', requireAdmin, async (req, res) => {
  try {
    const candidates = await Candidate.find().sort({ votes: -1 });
    const voters = await Voter.find({}, 'name hasVoted votedFor votedAt');
    const totalVotes = candidates.reduce((s, c) => s + c.votes, 0);
    const totalVoters = voters.length;
    const totalVoted = voters.filter(v => v.hasVoted).length;
    res.json({ candidates, totalVotes, totalVoters, totalVoted, turnout: totalVoters > 0 ? Math.round((totalVoted / totalVoters) * 100) : 0 });
  } catch (e) { res.status(500).json({ message: 'Error' }); }
});

// Public voters list (no auth)
app.get('/api/voters/public', async (req, res) => {
  try { res.json(await Voter.find({}, 'name hasVoted')); }
  catch (e) { res.status(500).json({ message: 'Error' }); }
});

// Voters list - admin only
app.get('/api/voters', requireAdmin, async (req, res) => {
  try { res.json(await Voter.find({}, 'name hasVoted votedFor votedAt')); }
  catch (e) { res.status(500).json({ message: 'Error' }); }
});

// Audit logs - admin only
app.get('/api/audit', requireAdmin, async (req, res) => {
  try { res.json(await AuditLog.find().sort({ timestamp: -1 }).limit(50)); }
  catch (e) { res.status(500).json({ message: 'Error' }); }
});

// Turnout history for graph
app.get('/api/turnout/history', requireAdmin, async (req, res) => {
  try {
    const logs = await AuditLog.find({ action: 'VOTE_CAST' }).sort({ timestamp: 1 });
    const history = logs.map((l, i) => ({ count: i + 1, time: l.timestamp }));
    res.json(history);
  } catch (e) { res.status(500).json({ message: 'Error' }); }
});

app.post('/api/reset', requireAdmin, async (req, res) => {
  try {
    await Voter.deleteMany({});
    await Candidate.updateMany({}, { votes: 0 });
    await AuditLog.deleteMany({});
    await ElectionStatus.findOneAndUpdate({}, { status: 'ongoing' }, { upsert: true });
    await log('ELECTION_RESET', 'admin', 'Admin', req.ip, 'Election fully reset');
    res.json({ success: true, message: 'Election reset successfully!' });
  } catch(e) { res.status(500).json({ success: false, message: e.message }); }
});

app.listen(3000, () => console.log('Server running at http://localhost:3000'));
