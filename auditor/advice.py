"""Default "how to fix it" text per category, used when a tool gives none."""

from auditor.finding import Category as C

FIX_ADVICE = {
    C.SECRET: "Move the value to an environment variable or a secrets manager, and rotate the leaked secret.",
    C.WEAK_CRYPTO: "Use a password hash (bcrypt, scrypt, argon2) for passwords, or SHA-256+ for checksums.",
    C.INSECURE_RANDOM: "Use the `secrets` module (Python) or `crypto.randomBytes` (Node) for tokens.",
    C.CODE_INJECTION: "Never evaluate user input as code; parse it explicitly (e.g. `ast.literal_eval`, `JSON.parse`).",
    C.SQL_INJECTION: "Use parameterised queries instead of building SQL from strings.",
    C.COMMAND_INJECTION: "Pass arguments as a list without a shell (`shell=False`, `execFile`).",
    C.XSS: "Use `textContent` or a template engine that escapes output instead of raw HTML.",
    C.INSECURE_DESERIALIZATION: "Do not unpickle/deserialise untrusted data; use JSON or `yaml.safe_load`.",
    C.TLS_DISABLED: "Keep certificate verification on; fix the certificate instead of disabling the check.",
    C.INSECURE_CONFIG: "Turn debug mode off in production and load settings from the environment.",
    C.MISSING_TIMEOUT: "Pass an explicit timeout so a slow server cannot hang the program.",
    C.SWALLOWED_EXCEPTION: "Catch the specific exception you expect and log or handle it; never ignore it silently.",
    C.VULNERABLE_DEPENDENCY: "Upgrade the package to a version where the vulnerability is fixed.",
    C.DUPLICATE_CODE: "Reuse the existing implementation instead of keeping two copies in sync.",
    C.UNUSED_CODE: "Delete code that is never used.",
    C.COMPLEXITY: "Split the function into smaller functions or return early to reduce nesting.",
    C.DEPRECATED_API: "Switch to the documented replacement API.",
    C.DEBUG_OUTPUT: "Remove debug output or use a logger with an appropriate level.",
}


def advice_for(category: str) -> str:
    return FIX_ADVICE.get(category, "")
