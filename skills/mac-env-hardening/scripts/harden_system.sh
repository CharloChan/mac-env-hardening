#!/bin/zsh -f
# Preserve the public entry point. Do not run shell startup files.
emulate -L zsh
exec /usr/bin/python3 -I -B "${0:A:h}/entry.py" system "$@"
