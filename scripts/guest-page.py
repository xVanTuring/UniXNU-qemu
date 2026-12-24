#!/usr/bin/env python3
"""The test page of run-qemu.py --net local: one HTTP exchange on standard input and output, started by QEMU for each connection the
guest makes to http://10.0.2.100/. No socket of this Mac is involved.

  guest-page.py LOG

The page shows text, a gradient, a decoded image and a canvas drawn by JavaScript, and its script then requests /report with what it
measured (/layers has one box for each kind of layer WebKit makes); every request goes to LOG, so a run shows whether the page was fetched and whether its script ran. /blob?N answers N MiB for a
transfer measurement, which the page makes too."""
import struct
import sys
import time
import zlib

PAGE = b"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>UniXNU QEMU</title><style>
body{font:22px -apple-system;margin:40px;background:linear-gradient(120deg,#fde2c4,#bfe0ff);color:#123}
.box{display:inline-block;width:160px;height:160px;border-radius:24px;margin-right:24px;vertical-align:top}
#spin{background:#e4572e;animation:turn 4s linear infinite}@keyframes turn{to{transform:rotate(360deg)}}
img{width:160px;height:160px;image-rendering:pixelated}</style></head><body>
<h1>Network and WebKit work</h1><p>\xe4\xb8\xad\xe6\x96\x87\xe6\x98\xbe\xe7\xa4\xba\xe6\xad\xa3\xe5\xb8\xb8 &middot; UniXNU in QEMU</p>
<div class="box" id="spin"></div><img class="box" src="/image.png"><canvas class="box" id="c" width="160" height="160"></canvas>
<p id="r">measuring...</p><p><a href="/layers">layers</a></p><script>
const g=document.getElementById('c').getContext('2d');for(let i=0;i<16;i++){g.fillStyle='hsl('+i*22+',80%,50%)';g.fillRect(i*10,160-i*10,10,i*10)}
let n=0;const t0=performance.now();function tick(t){n++;if(t-t0<2000)return requestAnimationFrame(tick);const fps=n/(t-t0)*1000;
const t1=performance.now();fetch('/blob?16').then(r=>r.arrayBuffer()).then(b=>{const mb=b.byteLength/1048576/((performance.now()-t1)/1000);
const s=fps.toFixed(0)+' frames/s, '+mb.toFixed(1)+' MiB/s';document.getElementById('r').textContent=s;
fetch('/report?fps='+fps.toFixed(1)+'&mibps='+mb.toFixed(1)+'&width='+innerWidth+'&image='+document.images[0].naturalWidth)})}
requestAnimationFrame(tick)</script></body></html>"""

LAYERS = b"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<style>body{font:18px -apple-system;margin:30px;background:#eef}.b{display:inline-block;width:150px;height:110px;margin:10px;border:1px solid #888;vertical-align:top}
.b>*{display:block;width:120px;height:60px;margin:4px 15px}</style></head><body><h2>layers</h2>
<div class=b>1 plain<div style="background:#e33"></div></div>
<div class=b>2 will-change<div style="background:#e33;will-change:transform"></div></div>
<div class=b>3 +text<div style="background:#e33;will-change:transform">text</div></div>
<div class=b>4 text only<div style="will-change:transform">text only</div></div>
<div class=b>5 gradient<div style="background:linear-gradient(red,blue);will-change:transform"></div></div>
<div class=b>6 opaque img<img src="/image.png" style="will-change:transform"></div>
<div class=b>7 canvas<canvas id=c width=120 height=60></canvas></div>
<div class=b>8 opaque canvas<canvas id=d width=120 height=60></canvas></div>
<div class=b>9 webgl<canvas id=e width=120 height=60></canvas></div>
<div class=b>10 radius<div style="background:#3a3;border-radius:20px;will-change:transform"></div></div>
<p id=r></p><script>for(const [i,o] of [['c',{}],['d',{alpha:false}]]){const g=document.getElementById(i).getContext('2d',o);g.fillStyle='#07c';g.fillRect(5,5,110,50);g.fillStyle='#fff';g.fillText('canvas',30,35)}
let gl=document.getElementById('e').getContext('webgl',{preserveDrawingBuffer:true});let w='no webgl';if(gl){gl.clearColor(1,.5,0,1);gl.clear(gl.COLOR_BUFFER_BIT);const p=new Uint8Array(4);gl.readPixels(5,5,1,1,gl.RGBA,gl.UNSIGNED_BYTE,p);w='webgl '+p.join()}
const q=document.getElementById('c').getContext('2d').getImageData(10,10,1,1).data.join();
let n=0;const t0=performance.now();function k(t){n++;if(t-t0<2000)return requestAnimationFrame(k);const f=(n/(t-t0)*1000).toFixed(1);r.textContent=w+' | 2d '+q+' | '+f+' fps';fetch('/report?'+encodeURIComponent(r.textContent))}requestAnimationFrame(k)</script></body></html>"""

def image():
    rows = b''.join(b'\0' + b''.join(bytes((x * 32, y * 32, 160)) for x in range(8)) for y in range(8))
    chunk = lambda kind, data: struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>2I5B', 8, 8, 8, 2, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(rows)) + chunk(b'IEND', b'')


def main():
    request = sys.stdin.buffer.readline().decode('latin-1').split()
    while sys.stdin.buffer.readline() not in (b'\r\n', b'\n', b''):
        pass
    path = request[1] if len(request) > 1 else ''
    with open(sys.argv[1], 'a') as log:
        log.write(f'{time.strftime("%H:%M:%S")} {" ".join(request[:2])}\n')
    status, kind, body = '200 OK', 'text/html', PAGE
    if path == '/image.png':
        kind, body = 'image/png', image()
    elif path.startswith('/blob?'):
        kind, body = 'application/octet-stream', bytes(min(int(path[6:] or 1), 256) << 20)
    elif path.startswith('/report'):
        kind, body = 'text/plain', b'ok'
    elif path == '/layers':
        body = LAYERS
    elif path != '/':
        status, kind, body = '404 Not Found', 'text/plain', b'not here'
    sys.stdout.buffer.write(f'HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode() + body)
    sys.stdout.buffer.flush()


main()
