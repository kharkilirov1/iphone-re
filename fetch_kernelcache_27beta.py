"""Fetch kernelcache from iOS 27.0 beta 4 IPSW for iPhone17,2 (iPhone 16 Pro Max).

Identical technique to fetch_kernelcache.py (HTTP Range partial ZIP extraction),
retargeted to the iOS 27 beta Seed channel. Build 24A5390f (~20 Jul 2026).

URL verified via ipswbeta.dev this session:
  https://updates.cdn-apple.com/2026SpringSeed/fullrestores/140-58266/54629342-ECF1-4E12-AF0F-46841C280A2D/iPhone17,2_27.0_24A5390f_Restore.ipsw

Output: kernelcache.release.<platform>  (IMG4/IM4P, LZFSE-compressed; ~20-25 MB)
"""
import io, os, sys, time, zipfile, urllib.request

URL = "https://updates.cdn-apple.com/2026SpringSeed/fullrestores/140-58266/54629342-ECF1-4E12-AF0F-46841C280A2D/iPhone17,2_27.0_24A5390f_Restore.ipsw"
OUTDIR = r"C:\Users\Kharki\Desktop\iphone_re\ios27_beta"
CHUNK = 32 * 1024 * 1024

class HttpFile(io.RawIOBase):
    def __init__(self, url):
        self.url = url
        req = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(req, timeout=60) as r:
            self.size = int(r.headers["Content-Length"])
        self.pos = 0
        self.buf = b""
        self.buf_start = -1
        self.downloaded = 0

    def readable(self): return True
    def seekable(self): return True
    def tell(self): return self.pos
    def seek(self, offset, whence=io.SEEK_SET):
        if whence == io.SEEK_CUR: offset = self.pos + offset
        elif whence == io.SEEK_END: offset = self.size + offset
        self.pos = max(0, min(offset, self.size))
        return self.pos

    def readinto(self, b):
        data = self.read(len(b))
        n = len(data)
        b[:n] = data
        return n

    def read(self, n=-1):
        if n is None or n < 0: n = self.size - self.pos
        out = bytearray()
        while n > 0 and self.pos < self.size:
            if not (self.buf_start <= self.pos < self.buf_start + len(self.buf)):
                start = (self.pos // CHUNK) * CHUNK
                end = min(start + CHUNK, self.size) - 1
                req = urllib.request.Request(self.url, headers={"Range": f"bytes={start}-{end}"})
                t0 = time.time()
                with urllib.request.urlopen(req, timeout=120) as r:
                    self.buf = r.read()
                self.buf_start = start
                self.downloaded += len(self.buf)
                mb = self.downloaded / 1e6
                print(f"  fetched {mb:.0f} MB (last chunk in {time.time()-t0:.1f}s)", flush=True)
            i = self.pos - self.buf_start
            take = min(n, len(self.buf) - i)
            out += self.buf[i:i+take]
            self.pos += take
            n -= take
        return bytes(out)

def main():
    os.makedirs(OUTDIR, exist_ok=True)
    hf = HttpFile(URL)
    print(f"iOS 27 beta 4 IPSW size: {hf.size/1e9:.2f} GB")
    zf = zipfile.ZipFile(io.BufferedReader(hf, buffer_size=CHUNK))
    entries = [i for i in zf.infolist() if "kernelcache" in i.filename.lower()]
    for i in entries:
        print(f"  {i.filename}  comp={i.compress_size/1e6:.1f}MB raw={i.file_size/1e6:.1f}MB")
    targets = [i for i in entries if i.filename.startswith("kernelcache.release.")]
    if not targets:
        print("NO kernelcache.release.* found"); sys.exit(1)
    t = max(targets, key=lambda i: i.file_size)
    print(f"Extracting: {t.filename}")
    out = os.path.join(OUTDIR, t.filename)
    with zf.open(t) as src, open(out, "wb") as dst:
        while True:
            b = src.read(8 * 1024 * 1024)
            if not b: break
            dst.write(b)
    print(f"DONE: {out} ({os.path.getsize(out)/1e6:.1f} MB)")

if __name__ == "__main__":
    main()
