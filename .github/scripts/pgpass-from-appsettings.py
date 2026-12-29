#!/usr/bin/env python3
"""Write a PostgreSQL password file from an appsettings JSON document read from standard input.

Usage: pgpass-from-appsettings.py <host> <port> <password file>

Reads ConnectionStrings:DefaultConnection (an Npgsql connection string), writes one line for <host>:<port> to the
password file, readable only by its owner, and prints the database name and the user name on two lines. The
password is written to the file and nowhere else. The host and port of the connection string are ignored: the
caller connects through a proxy.
"""
import json
import os
import sys


def strip_comments(text):
    """appsettings files may carry // and /* */ comments and trailing commas, which .NET accepts and json does not."""
    out, i, in_string = [], 0, False
    while i < len(text):
        c = text[i]
        if in_string:
            out.append(c)
            if c == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 1
            elif c == "\"":
                in_string = False
        elif c == "\"":
            in_string = True
            out.append(c)
        elif text.startswith("//", i):
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = len(text) if end < 0 else end + 2
            continue
        elif c == ",":
            rest = text[i + 1:].lstrip()
            if not rest[:1] in ("}", "]"):
                out.append(c)
        else:
            out.append(c)
        i += 1
    return "".join(out)


def parse_connection_string(value):
    parts = {}
    for pair in value.split(";"):
        if "=" not in pair:
            continue
        key, _, val = pair.partition("=")
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        parts[key.strip().lower().replace(" ", "")] = val
    return parts


def first(parts, *names):
    for name in names:
        if parts.get(name):
            return parts[name]
    return None


def escape(field):
    return field.replace("\\", "\\\\").replace(":", "\\:")


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    host, port, path = sys.argv[1:]

    text = sys.stdin.buffer.read().decode("utf-8-sig")
    try:
        settings = json.loads(text)
    except ValueError:
        try:
            settings = json.loads(strip_comments(text))
        except ValueError:
            sys.exit("The settings are not JSON.")

    connection = (settings.get("ConnectionStrings") or {}).get("DefaultConnection")
    if not connection:
        sys.exit("The settings have no ConnectionStrings:DefaultConnection.")

    parts = parse_connection_string(connection)
    database = first(parts, "database", "db")
    user = first(parts, "username", "userid", "user", "uid")
    password = first(parts, "password", "pwd", "psw")
    if not (database and user and password):
        sys.exit("ConnectionStrings:DefaultConnection needs a database, a user name and a password.")

    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as file:
        file.write(":".join([escape(host), escape(port), escape(database), escape(user), escape(password)]) + "\n")

    print(database)
    print(user)


if __name__ == "__main__":
    main()
