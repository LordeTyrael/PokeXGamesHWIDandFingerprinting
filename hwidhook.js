const base = Process.getModuleByName('pxgme.exe').base;
const RVA = { engine: 0x47ad70, agg: 0x47b510, salt: 0x47bd60, str: 0xed9580, u64: 0xd0dd00, u16: 0xd0d8c0 };
let inAgg = false, inSalt = false;

function rd(p) {
  try {
    const d = p.readPointer(), n = p.add(8).readU64().toNumber();
    return (n > 0 && n <= 65536 && !d.isNull()) ? { d, n } : { n: n || 0 };
  } catch (e) { return { n: -1 }; }
}
const hex = s => s.d ? Array.from(new Uint8Array(s.d.readByteArray(s.n)), x => x.toString(16).padStart(2, '0')).join('') : '';
const txt = s => { if (!s.d) return ''; try { return s.d.readUtf8String(s.n); } catch (e) { return hex(s); } };

Interceptor.attach(base.add(RVA.engine), {
  onEnter(a) {
    this.out = a[0]; this.mode = a[3].toInt32();
    const s = rd(a[2]);
    send({ tag: 'engine-enter', mode: this.mode, agg: inAgg, salt: inSalt, inLen: s.n, inText: txt(s), inHex: this.mode ? hex(s) : undefined });
  },
  onLeave() {
    const s = rd(this.out);
    send({ tag: 'engine-leave', mode: this.mode, outLen: s.n, outText: this.mode ? undefined : txt(s), outHex: this.mode ? hex(s) : undefined });
  }
});

Interceptor.attach(base.add(RVA.agg), { onEnter() { inAgg = true; }, onLeave() { inAgg = false; } });
Interceptor.attach(base.add(RVA.salt), { onEnter() { inSalt = true; }, onLeave() { inSalt = false; } });

const stream = (name, fn) => Interceptor.attach(base.add(RVA[name]), {
  onEnter(a) { if (inAgg || inSalt) send({ tag: 'stream', v: fn(a) }); }
});
stream('str', a => a[1].readUtf8String(a[2].toInt32()));
stream('u64', a => BigInt(a[1].toString()).toString());
stream('u16', a => a[1].toInt32() & 0xffff);
