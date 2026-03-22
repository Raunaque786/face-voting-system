const mongoose = require('mongoose');
const electionSchema = new mongoose.Schema({
  status: { type: String, enum: ['ongoing', 'ended'], default: 'ongoing' },
  startedAt: { type: Date, default: Date.now },
  endedAt: { type: Date }
});
module.exports = mongoose.model('ElectionStatus', electionSchema);
