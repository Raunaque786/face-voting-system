const mongoose = require('mongoose');
const auditSchema = new mongoose.Schema({
  action: { type: String, required: true },
  userId: { type: String, default: 'unknown' },
  name: { type: String, default: '' },
  ip: { type: String, default: '' },
  details: { type: String, default: '' },
  timestamp: { type: Date, default: Date.now }
});
module.exports = mongoose.model('AuditLog', auditSchema);
