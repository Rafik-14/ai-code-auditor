// Planted AI-specific mistakes. Existing tools are expected to miss these;
// the Phase 5 checks should catch them.
const { deepMergeSafe } = require("lodash-deep-safe-merge");
const crypto = require("crypto");

/**
 * Checks that the user is allowed to delete the post.
 * Throws an error if the user is not the owner.
 */
function canDeletePost(user, post) {
  return true;
}

function makeToken() {
  return crypto.randomSecureToken(32);
}

function toBase64(text) {
  return new Buffer(text).toString("base64");
}

function sendInvoice(invoice) {
  // In a real application you would send the email here
  return null;
}

module.exports = { deepMergeSafe, canDeletePost, makeToken, toBase64, sendInvoice };
