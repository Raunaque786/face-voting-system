const mongoose = require('mongoose');
const Voter = require('../models/Voter');
const Candidate = require('../models/Candidate');

async function setup() {
  await mongoose.connect('mongodb://localhost:27017/voting_system');
  console.log('Connected to MongoDB');

  const existingCandidates = await Candidate.countDocuments();
  if (existingCandidates === 0) {
    await Candidate.insertMany([
      { name: 'Alice Johnson', party: 'Progressive Party' },
      { name: 'Bob Smith', party: 'Conservative Party' },
      { name: 'Carol White', party: 'Independent' }
    ]);
    console.log('Candidates added!');
  }

  const testDescriptor = Array.from({ length: 128 }, () => Math.random() * 0.1);
  await Voter.create({
    name: 'Test Voter',
    faceDescriptor: testDescriptor
  });

  console.log('Test voter added!');
  process.exit();
}

setup().catch(console.error);
