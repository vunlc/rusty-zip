"""Creates zip fixtures with Python's zipfile (run with python3 -I make_fixtures.py OUTDIR)."""
import io
import sys
import zipfile

out = sys.argv[1]

# archive + item comments
with zipfile.ZipFile(out + "/comments.zip", "w", zipfile.ZIP_DEFLATED) as z:
    z.comment = b"archive comment"
    zi = zipfile.ZipInfo("a.txt", date_time=(2020, 1, 2, 3, 4, 6))
    zi.comment = b"item comment"
    zi.compress_type = zipfile.ZIP_DEFLATED
    z.writestr(zi, b"hello " * 100)
    z.writestr("b.txt", b"second")


class Unseekable(io.RawIOBase):
    def __init__(self, f):
        self.f = f

    def writable(self):
        return True

    def write(self, b):
        return self.f.write(b)

    def seekable(self):
        return False


# streamed archive: data descriptors
with open(out + "/dd.zip", "wb") as f:
    with zipfile.ZipFile(Unseekable(f), "w", zipfile.ZIP_DEFLATED) as z:
        with z.open("stream1.txt", "w") as w:
            w.write(b"streamed data " * 1000)
        with z.open("dir/stream2.bin", "w") as w:
            w.write(bytes(range(256)) * 300)
        z.writestr("small.txt", b"x")
