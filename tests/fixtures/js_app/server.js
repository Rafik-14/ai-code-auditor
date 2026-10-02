// Planted general problems (security + quality). See ../expected.json.
const express = require("express");
const { exec } = require("child_process");
const crypto = require("crypto");

const app = express();
const SESSION_SECRET = "pR7kL2vX9qW4zN8mT3bF6hJ1dS5gA0cE";

app.get("/calc", (req, res) => {
  res.send(String(eval(req.query.expr)));
});

app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, (err, out) => res.send(out));
});

function hashPassword(password) {
  return crypto.createHash("md5").update(password).digest("hex");
}

function loadSettings(text) {
  try {
    return JSON.parse(text);
  } catch (e) {}
}

function renderName(element, name) {
  element.innerHTML = "<b>" + name + "</b>";
}

const compile = new Function("code", "return code.length");

module.exports = { app, hashPassword, loadSettings, renderName, compile, SESSION_SECRET };
