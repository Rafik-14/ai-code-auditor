"""Planted general problems (security + quality). See ../expected.json."""

import hashlib
import json
import pickle
import random
import sqlite3
import subprocess

import requests
from flask import Flask

app = Flask(__name__)

API_KEY = "x9Fq2LmZ7vRt4WpK8sNd3HbY6cJ1aQe5"
DB_PASSWORD = "hunter2-prod"


def get_user(user_id):
    conn = sqlite3.connect("app.db")
    query = "SELECT * FROM users WHERE id = '%s'" % user_id
    return conn.execute(query).fetchall()


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def make_reset_token():
    return str(random.randint(100000, 999999))


def run_backup(path):
    subprocess.run("tar czf backup.tgz " + path, shell=True)


def load_session(blob):
    return pickle.loads(blob)


def fetch_profile(url):
    return requests.get(url, verify=False).json()


def calculate(expression):
    return eval(expression)


def parse_config(text):
    try:
        return json.loads(text)
    except:
        pass


if __name__ == "__main__":
    app.run(debug=True)
