const fs = require('node:fs'); // a Node builtin: what makes @types/node used
const cjs = require('used-cjs');
const sub = require('used-sub/lib/thing');
module.exports = { cjs, sub, fs };
