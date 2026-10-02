from auditor.parsing import parse_source

PY = '''
import os.path as osp, json
from .models import User as U
from requests import *

@app.route("/users")
@login_required
async def get_user(user_id, *args, retries: int = 3, **kwargs):
    """Fetch a user and raise KeyError if missing."""
    # TODO: cache this
    data = requests.get(url, timeout=5, verify=True)
    if not data:
        raise KeyError(user_id)
    return data.json()

class Service:
    def save(self, item):
        def helper():
            return None
        return True
'''


def test_python_imports():
    result = parse_source(PY, "python")
    got = [(i.module, i.name, i.alias, i.kind) for i in result.imports]
    assert got == [
        ("os.path", None, "osp", "import"),
        ("json", None, None, "import"),
        (".models", "User", "U", "from"),
        ("requests", "*", None, "from"),
    ]
    assert result.imports[2].is_relative
    assert result.imports[0].top_level_package == "os"


def test_python_functions():
    result = parse_source(PY, "python")
    by_name = {f.qualname: f for f in result.functions}
    assert set(by_name) == {"get_user", "Service.save", "Service.save.helper"}

    fn = by_name["get_user"]
    assert fn.is_async
    assert fn.decorators == ['app.route("/users")', "login_required"]
    assert fn.params == ["user_id", "*args", "retries", "**kwargs"]
    assert fn.docstring == "Fetch a user and raise KeyError if missing."
    assert [r.value for r in fn.returns] == ["data.json()"]
    assert [r.value for r in fn.raises] == ["KeyError(user_id)"]
    assert fn.line == 6  # starts at the first decorator

    # Returns of a nested function belong to the nested function only.
    assert [r.value for r in by_name["Service.save"].returns] == ["True"]
    assert [r.value for r in by_name["Service.save.helper"].returns] == ["None"]
    assert by_name["Service.save"].class_name == "Service"
    assert by_name["Service.save.helper"].class_name is None


def test_python_calls_and_comments():
    result = parse_source(PY, "python")
    get = next(c for c in result.calls if c.callee == "requests.get")
    assert (get.receiver, get.name, get.arg_count, get.keywords) == ("requests", "get", 1, ["timeout", "verify"])
    assert get.function == "get_user"
    decorator_call = next(c for c in result.calls if c.callee == "app.route")
    assert decorator_call.function is None  # decorators run at module level
    assert [c.text for c in result.comments] == ["# TODO: cache this"]
    assert result.function_at(get.line).qualname == "get_user"


JS = """
import express, { Router as R, json } from "express";
import * as path from "node:path";
import "./polyfill";
const fs = require("fs");
const { readFile, writeFile: write } = require("fs/promises");

/**
 * Deletes a post.
 * Throws if the user is not the owner.
 */
export async function deletePost(user, post = {}, ...rest) {
  if (!user) throw new Error("no user");
  return db.remove(post.id, { force: true, retries: 2 });
}

const double = (x) => x * 2;

class Repo {
  save(item) { return new Buffer(item); }
}

app.get("/x", (req, res) => { res.send("ok"); });
"""


def test_javascript_imports():
    result = parse_source(JS, "javascript")
    got = [(i.module, i.name, i.alias, i.kind) for i in result.imports]
    assert got == [
        ("express", "default", "express", "import"),
        ("express", "Router", "R", "import"),
        ("express", "json", None, "import"),
        ("node:path", "*", "path", "import"),
        ("./polyfill", None, None, "import"),
        ("fs", None, "fs", "require"),
        ("fs/promises", "readFile", None, "require"),
        ("fs/promises", "writeFile", "write", "require"),
    ]
    assert result.imports[4].is_relative
    assert result.imports[6].top_level_package == "fs"


def test_javascript_functions():
    result = parse_source(JS, "javascript")
    by_name = {f.qualname: f for f in result.functions}
    assert set(by_name) == {"deletePost", "double", "Repo.save", "<callback:app.get>"}

    fn = by_name["deletePost"]
    assert fn.is_async
    assert fn.params == ["user", "post", "...rest"]
    assert fn.docstring == "Deletes a post.\nThrows if the user is not the owner."
    assert [r.value for r in fn.raises] == ['new Error("no user")']

    double = by_name["double"]
    assert double.returns[0].implicit and double.returns[0].value == "x * 2"
    assert by_name["Repo.save"].class_name == "Repo"


def test_javascript_calls():
    result = parse_source(JS, "javascript")
    remove = next(c for c in result.calls if c.callee == "db.remove")
    assert remove.keywords == ["force", "retries"]
    assert remove.function == "deletePost"
    buffer = next(c for c in result.calls if c.callee == "Buffer")
    assert buffer.is_new


def test_syntax_errors_are_tolerated():
    result = parse_source("def broken(:\n    return 1\n", "python")
    assert result.has_errors
