const mongoose = require('mongoose');

const voterSchema = new mongoose.Schema({
  name: { type: String, required: true },
  faceDescriptor: { type: [Number], required: true },
  hasVoted: { type: Boolean, default: false },
  votedFor: { type: String, default: null },
  votedAt: { type: Date, default: null }
});

module.exports = mongoose.model('Voter', voterSchema);