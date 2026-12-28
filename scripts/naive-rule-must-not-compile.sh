#!/bin/sh
# Fails if the naive rule compiles, or if it is rejected for any other reason.
set -eu
cd "$(dirname "$0")/.."
work=compile_check
trap 'rm -rf "$work"' EXIT
mkdir -p "$work"
echo '(library (name compile_check) (libraries agent_trace))' > "$work/dune"

cp must_not_compile/bound_rule.ml "$work/rule.ml"
dune build "./$work"
echo "ok: the bound rule compiles"

cp must_not_compile/naive_rule.ml "$work/rule.ml"
if dune build "./$work" 2> "$work/error.txt"; then
  echo "FAIL: the naive rule compiles"
  exit 1
fi
cat "$work/error.txt"
# The compiler may or may not print the library name in front of a module.
message=$(tr '\n' ' ' < "$work/error.txt" | tr -s ' ' | sed 's/Agent_trace[._]*//g')
for expected in \
  'This expression has type string list' \
  'but an expression was expected of type Known_recipient.t list' \
  'Type string is not compatible with type Known_recipient.t'
do
  case $message in
    *"$expected"*) ;;
    *) echo "FAIL: the compiler did not say: $expected"; exit 1 ;;
  esac
done
echo "ok: the compiler rejects the naive rule"
