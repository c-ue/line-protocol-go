#!/bin/zsh
# extract Thrift TField table from a jadx struct class; arg = file
f="$1"
cls=$(command grep -oE '"[A-Za-z_][A-Za-z0-9_]*", \(byte\) [0-9]+, [0-9]+\)' "$f" | head -1)
command grep -oE '[a-z0-9]+\.c\("[A-Za-z_][A-Za-z0-9_]*", \(byte\) [0-9]+, [0-9]+\)' "$f" \
 | sed -E 's/.*c\("([A-Za-z_0-9]+)", \(byte\) ([0-9]+), ([0-9]+)\)/\3\t\2\t\1/' | sort -n | \
 awk -F'\t' '{t=$2; n=($2==2?"bool":$2==3?"byte":$2==4?"double":$2==6?"i16":$2==8?"i32":$2==10?"i64":$2==11?"string":$2==12?"struct":$2==13?"map":$2==14?"set":$2==15?"list":"t"$2); printf "  %2d: %-8s %s\n",$1,n,$3}'
