set -e
cd /
mksquashfs /src /out/v3_le.squashfs -le -b 4096 -noappend -all-root >/dev/null && echo ok v3le
mksquashfs /src /out/v3_be.squashfs -be -b 4096 -noappend -all-root >/dev/null && echo ok v3be
mksquashfs /src /out/v2_le.squashfs -2.0 -le -b 4096 -noappend -all-root >/dev/null && echo ok v2le || echo FAIL v2le
mksquashfs /src /out/v2_be.squashfs -2.0 -be -b 4096 -noappend -all-root >/dev/null && echo ok v2be || echo FAIL v2be
mksquashfs /src /out/v3_le_nofrag.squashfs -le -b 4096 -noappend -no-fragments >/dev/null && echo ok v3nofrag
ls -la /out
