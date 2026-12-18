#!/bin/sh
set -e
apk add --no-cache squashfs-tools util-linux-misc python3 >/dev/null 2>&1 || apk add --no-cache squashfs-tools util-linux python3
mkdir -p /src/dir/sub /out
cd /src
PYTHONUTF8=1 python3 - <<'PY'
import random, os
random.seed(7)
def text(n):
    w = ["alpha","beta","gamma","squash","fs","block","fragment","data","\n"]
    s = []
    l = 0
    while l < n:
        x = random.choice(w); s.append(x); l += len(x)+1
    return (" ".join(s))[:n].encode()
open("empty.txt","wb").close()
open("small.txt","wb").write(b"hello squashfs\n")
open("dir/text_20k.txt","wb").write(text(20000))
open("dir/sub/random_9000.bin","wb").write(bytes(random.getrandbits(8) for _ in range(9000)))
open("dir/sub/mixed_13000.bin","wb").write(text(5000)+bytes(random.getrandbits(8) for _ in range(4000))+text(4000))
open("dir/zeros_8192.bin","wb").write(bytes(8192))
open("exact_4096.txt","wb").write(text(4096))
open("dir/tiny1.txt","wb").write(b"1")
open("dir/tiny2.txt","wb").write(b"22")
open("dir/\u00fcml\u00e4ut \u65e5\u672c.txt","wb").write(b"utf8 name")
open("dir/big_text_300k.txt","wb").write(text(300000))
PY
ln -s dir/text_20k.txt link_to_text
ln -s mixed_13000.bin dir/sub/rel_link
ln dir/tiny1.txt hardlink_tiny1.txt
mkdir emptydir
find . -exec touch -h -d "2023-04-05 06:07:08" {} +
cd /
for c in gzip lzo xz zstd lz4 lzma; do
  mksquashfs /src /out/v4_$c.squashfs -comp $c -b 4096 -noappend -all-root -quiet -no-progress >/dev/null 2>&1 && echo ok $c || echo FAIL $c
done
mksquashfs /src /out/v4_gzip_128k.squashfs -comp gzip -noappend -quiet -no-progress >/dev/null && echo ok 128k
mksquashfs /src /out/v4_gzip_nofrag.squashfs -comp gzip -b 4096 -noappend -no-fragments -quiet -no-progress >/dev/null && echo ok nofrag
mksquashfs /src /out/v4_gzip_uncomp.squashfs -comp gzip -b 4096 -noappend -noI -noD -noF -noX -quiet -no-progress >/dev/null && echo ok uncomp
mkfs.cramfs /src /out/le.cramfs >/dev/null && echo ok cramfs
mkfs.cramfs -N big /src /out/be.cramfs >/dev/null && echo ok cramfs-be || echo FAIL be
mkfs.cramfs -b 8192 /src /out/b8k.cramfs >/dev/null 2>&1 && echo ok cramfs8k || echo FAIL 8k
ls -la /out
