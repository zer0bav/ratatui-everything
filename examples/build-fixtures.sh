#!/bin/sh
# Rebuild the binary fixtures. Needs clang, lld and llvm-dlltool.
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
llvm-dlltool -m i386:x86-64 -d src/kernel32.def -l "$tmp/kernel32.lib"
llvm-dlltool -m i386:x86-64 -d src/wininet.def -l "$tmp/wininet.lib"
clang --target=x86_64-pc-windows-msvc -O1 -c src/sample_pe.c -o "$tmp/sample.obj" -fno-stack-protector
lld-link /nologo /entry:start /subsystem:console /nodefaultlib /dynamicbase /nxcompat \
  "$tmp/sample.obj" "$tmp/kernel32.lib" "$tmp/wininet.lib" /out:sample.exe
clang -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now src/hello.c -o hello.elf
echo "built sample.exe and hello.elf"
