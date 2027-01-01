const crypto = require('crypto');
const https = require('https');
const jwt = require('jsonwebtoken');

/* createSign('RSA-SHA1') was dropped */
const agent = new https.Agent({ ecdhCurve: 'prime256v1' });

function issue(claims, key) {
  return jwt.sign(claims, key, { algorithm: 'ES256' });
}

function callbackSignature(body, key) {
  return crypto.createSign('RSA-SHA256').update(body).sign(key, 'base64');
}

function session() {
  return crypto.createECDH('secp256k1');
}

function dedupe(body) {
  return crypto.createHash('sha1').update(body).digest('hex');
}

module.exports = { agent, issue, callbackSignature, session, dedupe };
