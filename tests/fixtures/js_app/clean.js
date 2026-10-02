// Decoys: code that looks suspicious but is fine. Any medium/high finding
// here is a false alarm.
const crypto = require("crypto");
const { execFile } = require("child_process");

const PASSWORD_HINT = "Use at least 12 characters";

function checksum(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

function newToken() {
  return crypto.randomBytes(32).toString("hex");
}

function listFiles(folder, callback) {
  execFile("ls", ["-la", folder], callback);
}

function setLabel(element, text) {
  element.textContent = text;
}

function readJson(text) {
  try {
    return JSON.parse(text);
  } catch (error) {
    console.error("Invalid JSON", error);
    return null;
  }
}

module.exports = { PASSWORD_HINT, checksum, newToken, listFiles, setLabel, readJson };
