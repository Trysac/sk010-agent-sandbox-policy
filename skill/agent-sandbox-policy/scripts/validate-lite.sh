#!/bin/sh
# Lite validator for agent-sandbox-policy (checks SK010-R01, SK010-R02, SK010-R03)
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: validate-lite.sh <policy.yaml>" >&2
    exit 2
fi

file="$1"
if [ ! -f "$file" ] || [ ! -r "$file" ]; then
    echo "$file:1: ERROR cannot read policy file" >&2
    exit 2
fi

awk '
BEGIN {
    section = ""
    subsection = ""
    has_tier = 0
    paths_line = 1
    deny_ssh = 0
    deny_aws = 0
    deny_env = 0
    findings = 0
    syntax_err = 0
}
{
    raw = $0
    sub(/#.*/, "", raw)
    if (raw ~ /^[[:space:]]*$/) next
    if (raw ~ /\t/) {
        printf "%s:%d: ERROR tab indentation is not valid YAML\n", FILENAME, FNR > "/dev/stderr"
        syntax_err = 1
        exit 2
    }
    trimmed = raw
    sub(/^[[:space:]]+/, "", trimmed)
    sub(/[[:space:]]+$/, "", trimmed)

    if (raw ~ /^[^[:space:]-]/) {
        if (trimmed !~ /^[a-z_]+:/) {
            printf "%s:%d: ERROR malformed top-level key\n", FILENAME, FNR > "/dev/stderr"
            syntax_err = 1
            exit 2
        }
        split(trimmed, kv, ":")
        key = kv[1]
        val = kv[2]
        sub(/^[[:space:]]+/, "", val)
        sub(/[[:space:]]+$/, "", val)
        subsection = ""
        if (key == "tier") {
            if (val !~ /^[1-4]$/) {
                printf "%s:%d: ERROR invalid tier value\n", FILENAME, FNR > "/dev/stderr"
                syntax_err = 1
                exit 2
            }
            has_tier = 1
            section = ""
        } else if (key == "paths") {
            section = "paths"
            paths_line = FNR
        } else if (key == "commands") {
            section = "commands"
        } else if (key == "network") {
            section = "network"
        } else if (key == "limits") {
            section = "limits"
        } else {
            printf "%s:%d: ERROR unknown top-level key %s\n", FILENAME, FNR, key > "/dev/stderr"
            syntax_err = 1
            exit 2
        }
        next
    }

    if (trimmed ~ /^-/) {
        item = trimmed
        sub(/^-[[:space:]]*/, "", item)
        gsub(/^[""]|[""]$/, "", item)
        gsub(/^\x27|\x27$/, "", item)
        if (section == "paths" && subsection == "allow") {
            if (item == "/" || item == "/*" || item == "~" || item == "~/" || item ~ /^~\// || item == "/home" || item == "/root" || item == "/Users") {
                printf "%s:%d: SK010-R01 allowed path %s includes root or home directory\n", FILENAME, FNR, item
                findings++
            }
        } else if (section == "paths" && subsection == "deny") {
            if (item == "~/.ssh" || item == "~/.ssh/") deny_ssh = 1
            if (item == "~/.aws" || item == "~/.aws/") deny_aws = 1
            if (item == "./.env" || item == ".env") deny_env = 1
        } else if (section == "commands" && subsection == "allow") {
            if (item !~ /^\// || item ~ /\.\./) {
                printf "%s:%d: SK010-R03 allowed command %s must use an absolute path\n", FILENAME, FNR, item
                findings++
            }
        }
        next
    }

    if (trimmed ~ /^[a-z_]+:/) {
        split(trimmed, kv, ":")
        subkey = kv[1]
        subsection = subkey
        next
    }

    printf "%s:%d: ERROR malformed YAML line\n", FILENAME, FNR > "/dev/stderr"
    syntax_err = 1
    exit 2
}
END {
    if (syntax_err == 1) exit 2
    if (has_tier == 0) {
        printf "%s:1: ERROR missing tier declaration\n", FILENAME > "/dev/stderr"
        exit 2
    }
    if (deny_ssh == 0 || deny_aws == 0 || deny_env == 0) {
        printf "%s:%d: SK010-R02 credential paths (~/.ssh, ~/.aws, ./.env) are not all denied\n", FILENAME, paths_line
        findings++
    }
    if (findings > 0) exit 1
    exit 0
}
' "$file"
