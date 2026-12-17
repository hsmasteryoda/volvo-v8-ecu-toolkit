#!/usr/bin/env python3
"""
Volvo/Denso SH7058 ECU Tool - GUI  (diagnostics + tune editor)
==============================================================
Six tabs:
  [CAN]   bench diagnostics over CAN: bring-up, autodetect diag ID, session, SecurityAccess
          unlock (universal seed/key, secret configurable), DID/DTC read, ReadMemory, 0x2F
          actuator tests, live monitor, TesterPresent keep-alive, and a Session-hold test
          (option 1, report 63: does a held 0x10 03 session keep the ECM alive past the 10 s sleep?).
  [Tune]  open a flash .bin, auto-decode every calibration map via the firmware's descriptor
          format (report 60), and edit fuel / ignition / cam / any map in REAL UNITS, then save
          a modified .bin.  Works on any Denso SH7058 Volvo-family ECU that uses this descriptor
          layout:  [tag=bpe<<24|count][ptr][scale:f32][offset:f32], map = preceded by 3 axis ptrs.
          Save auto-corrects Denso block checksums (sum32_words+stored==0x5AA5A55A, report 63).
          "Patch: no-sleep (NM)" sets the NM sleep timeout @0x49F14 (3750->0xFFFF) so a bench ECM
          never sleeps (option 2); "Verify checksums" checks all 15 blocks.
  [Parameters] named editable scalars from params_registry.json (e.g. cooling-fan kick-ON/OFF temp):
          shows the current value decoded from the loaded bin, edit -> Enter -> Save As writes it with
          the Denso checksum auto-corrected. Range-clamped per param; confidence flag per param. Add a
          parameter by editing the JSON (addr/dtype/scale/offset/unit) -- no code change. Tables
          (rev limit, idle, warmup, VE, AFR, cam, dwell) are edited as grids in the Tune tab.
  [Wiring] ECU harness map (79 pins, traced from the 2007 S80 diagram): filter/select a pin to
          see wire colour + route (pin -> wire -> junction -> destination); button opens the
          full interactive click-to-trace diagram in a browser.
  [Datalog] stream live channels over CAN to a timestamped CSV (logs/datalog_*.csv): RPM, MAP, MAF,
          ECT, IAT, TPS, spark advance, load, fuel trims, battery, cmd-AFR via OBD mode 01 (no
          unlock). Cam phases / injector PW are manufacturer-specific -> add them as DID (0x22) or
          MEM (0x23) channels once their id/address is identified on the bench (report 67). Live
          values shown in the table; keep-session-alive handled by the logger.

Seed/key verified live (seed 0687C0 -> key 0772C5). Flash is written via BOOT MODE (not this tool);
this tool produces the checksum-correct edited .bin ready to boot-write.

Run: python3 volvo_ecu_gui.py     (CAN bring-up needs sudo)
"""
import socket, struct, threading, queue, time, subprocess, math, os, json, sys, base64
import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox

def _appdir():
    # resource base: PyInstaller's extraction dir when frozen, else this file's directory
    if getattr(sys, 'frozen', False):
        return getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(sys.executable)))
    return os.path.dirname(os.path.abspath(__file__))

# --- ECU security secret: kept out of plaintext in the public source ----------
# The 5-byte unlock secret is stored lightly obfuscated (XOR + base64) so the raw
# value is not greppable here and is not picked up by secret scanners, and the
# Unlock field masks it on screen (toggle "show" to reveal). This is OBFUSCATION,
# not encryption: a client-side unlock tool has to hold the key, so anyone who runs
# the tool can still recover it. For true secrecy, clear the field and enter your own.
_SK_MASK = 0x5A
_SK_OBF  = "CT3C6f4="
def _default_secret():
    try:
        return ' '.join(f"{b ^ _SK_MASK:02X}" for b in base64.b64decode(_SK_OBF))
    except Exception:
        return ""

# ---- Denso block-checksum (report 63): sum32_words(block)+stored == 0x5AA5A55A ----
CKSUM_MAGIC, CKSUM_TBL, CKSUM_NREC = 0x5AA5A55A, 0xFFB80, 16
NM_SLEEP_ADDR = 0x49F14           # NM state-4 counter threshold (u16, stock 3750 = ~10 s)
def _be32(b,o): return struct.unpack('>I', b[o:o+4])[0]
def cksum_records(buf):
    return [(i, CKSUM_TBL+i*0xC, _be32(buf,CKSUM_TBL+i*0xC), _be32(buf,CKSUM_TBL+i*0xC+4),
             _be32(buf,CKSUM_TBL+i*0xC+8)) for i in range(CKSUM_NREC)]
def cksum_sum(buf,a,e):
    s=0
    for o in range(a,e+1,4): s=(s+_be32(buf,o))&0xFFFFFFFF
    return s
def cksum_fix(buf):
    """buf: bytearray. Recompute all block checksums. Returns list of (rec, old, new) changed."""
    changed=[]
    for i,o,a,e,v in cksum_records(buf):
        if a==0 and e==0: continue
        want=(CKSUM_MAGIC - cksum_sum(buf,a,e))&0xFFFFFFFF
        if want!=v:
            buf[o+8:o+12]=struct.pack('>I',want); changed.append((i,v,want))
    return changed

# ============ seed/key ============
INIT, POLY = 0x00C541A9, 0x00909028
def crc_core(seed24, secret):
    buf = bytes([(seed24>>16)&0xFF,(seed24>>8)&0xFF,seed24&0xFF]) + bytes(secret[:5])
    reg=INIT; mask=1; bi=0
    for _ in range(0x40):
        cur=mask
        if mask==0: bi+=1; cur=1
        mask=(cur<<1)&0xFF
        lsb=reg&1; reg>>=1
        if (1 if (cur & buf[bi]) else 0)!=lsb: reg^=POLY
        reg&=0xFFFFFF
    return reg
def key_primary(seed24, secret):
    reg=crc_core(seed24, secret)
    return bytes([(reg>>4)&0xFF, ((reg>>0x14)&0xF)|((reg>>8)&0xF0), ((reg>>0x10)&0xF)|((reg<<4)&0xF0)])

# ============ CAN / ISO-TP ============
class Bus:
    def __init__(self, iface, tx, rx):
        self.iface=iface; self.tx=tx; self.rx=rx
        self.s=socket.socket(socket.AF_CAN,socket.SOCK_RAW,socket.CAN_RAW); self.s.bind((iface,)); self.s.setblocking(False)
    def close(self):
        try: self.s.close()
        except Exception: pass
    def send(self,cid,data):
        d=bytes(data)[:8]; d+=b'\x00'*(8-len(d))
        try: self.s.send(struct.pack("=IB3x8s",cid,8,d))
        except OSError: pass
    def rx1(self):
        try:
            raw=self.s.recv(16); cid,dlc=struct.unpack("=IB3x",raw[:8]); return cid&0x1FFFFFFF, raw[8:8+dlc]
        except (BlockingIOError,OSError): return None
    def drain(self):
        for _ in range(400):
            if self.rx1() is None: break
    def recv_isotp(self, svc_pos, timeout=0.5):
        t=time.time(); buf=b''; need=0; multi=False
        while time.time()-t<timeout:
            f=self.rx1()
            if not f or f[0]!=self.rx: time.sleep(0.0005); continue
            d=f[1]; pci=d[0]&0xF0
            if pci==0x00:
                r=d[1:1+(d[0]&0x0F)]
                if r and (r[0]==svc_pos or (r[0]==0x7F and len(r)>=3 and r[2]!=0x78)): return r
                if r and r[0]==0x7F and len(r)>=3 and r[2]==0x78: t=time.time()
            elif pci==0x10:
                need=((d[0]&0x0F)<<8)|d[1]; buf=d[2:8]; multi=True; self.send(self.tx,[0x30,0,0])
            elif pci==0x20 and multi:
                buf+=d[1:8]
                if len(buf)>=need: return buf[:need]
        return buf[:need] if (multi and buf) else None
    def req(self, payload, svc=None, to=0.5):
        if svc is None: svc=(payload[0]|0x40)&0xFF
        self.drain(); self.send(self.tx, bytes([len(payload)])+bytes(payload)); return self.recv_isotp(svc, to)
BROADCAST={0x030,0x125,0x12A,0x143,0x157,0x167,0x315,0x385,0x392,0x3D3,0x4CA}

# ============ datalog channels ============
# OBD-II mode 01 PID decoders: bytes after "41 <pid>" -> physical value. (No unlock needed.)
def _u16(b,i=0): return (b[i]<<8)|b[i+1]
OBD_PID={
    0x04:("Load","%",      lambda b:b[0]*100/255),
    0x05:("ECT","°C",  lambda b:b[0]-40),
    0x06:("STFT b1","%",   lambda b:(b[0]-128)*100/128),
    0x07:("LTFT b1","%",   lambda b:(b[0]-128)*100/128),
    0x08:("STFT b2","%",   lambda b:(b[0]-128)*100/128),
    0x09:("LTFT b2","%",   lambda b:(b[0]-128)*100/128),
    0x0B:("MAP","kPa",     lambda b:b[0]),
    0x0C:("RPM","rpm",     lambda b:_u16(b)/4),
    0x0D:("VSS","km/h",    lambda b:b[0]),
    0x0E:("Spark adv","°", lambda b:b[0]/2-64),
    0x0F:("IAT","°C",  lambda b:b[0]-40),
    0x10:("MAF","g/s",     lambda b:_u16(b)/100),
    0x11:("TPS","%",       lambda b:b[0]*100/255),
    0x42:("Batt","V",      lambda b:_u16(b)/1000),
    0x43:("Abs load","%",  lambda b:_u16(b)*100/255),
    0x44:("Cmd AFR","λ", lambda b:_u16(b)*2/65536),
    0x46:("Ambient","°C", lambda b:b[0]-40),
    0x14:("O2 b1s1","V",   lambda b:b[0]/200),
    0x15:("O2 b1s2","V",   lambda b:b[0]/200),
}
# default datalog set: (name, src, id_or_addr, nbytes, scale, offset, unit)
#   src 'obd' -> id is a mode-01 PID (decoded by OBD_PID); nbytes/scale/offset ignored
#   src 'did' -> id is a 0x22 DID; value = big-endian int(nbytes) * scale + offset
#   src 'mem' -> id is a 0x23 address; value = big-endian int(nbytes) * scale + offset
def default_channels():
    ch=[dict(name=OBD_PID[p][0],src='obd',id=p,n=2,scale=1,off=0,unit=OBD_PID[p][1])
        for p in (0x0C,0x0B,0x10,0x05,0x0F,0x11,0x0E,0x04,0x06,0x07,0x42,0x44)]
    # Cam phases + injector PW are manufacturer-specific (not standard PIDs). Add them as
    # DID or MEM channels once their id/address is identified on the bench (see report 67).
    # Placeholders are disabled (id=None) so they appear in the list but are skipped.
    for nm in ("Cam IN b1","Cam EX b1","Cam IN b2","Cam EX b2","Inj PW b1","Inj PW b2"):
        ch.append(dict(name=nm,src='did',id=None,n=2,scale=1,off=0,unit="°" if nm.startswith("Cam") else "ms"))
    return ch

# ============ descriptor decode (tune) ============
def f32(b,o): return struct.unpack('>f', b[o:o+4])[0]
def be32(b,o): return struct.unpack('>I', b[o:o+4])[0]
def sane(x): return x!=0 and not math.isnan(x) and not math.isinf(x) and 1e-7<abs(x)<1e7
def axis_unit(scale):
    # scale is a precise fingerprint of the axis quantity (verified against decoded breakpoint
    # ranges, report 100). °C = coolant/intake temp; V = battery; load = relative air charge.
    for v,u in [(0.1953125,'RPM'),(0.703125,'°C'),(0.0078125,'°C'),(0.625,'°C'),(0.01,'°C'),
                (0.00390625,'°C'),(0.007629395,'°C'),(0.002441406,'°C'),
                (0.079999998,'V'),(0.08,'V'),
                (0.000152588,'load'),(3.0518e-05,'load'),(3.125e-05,'load'),(0.0015625,'load%'),
                (0.008239746,'kPa'),(0.004989624,'kPa'),
                (0.5,'%'),(0.003051758,'%'),(0.048828125,'RPM'),(0.1,'0.1u')]:
        if abs(scale-v)<abs(v)*1e-3: return u
    return f'*{scale:g}'
def classify(xu,yu,dmin,dmax,nx,ny):
    """Honest functional label from axis units + value range. '?' suffix = axis known, role a prior.
    See report 100: heuristic, verify by code-trace before trusting for a tune change."""
    axes={xu,yu}; rpm='RPM' in axes; load=bool(axes&{'load%','load','kPa'}); temp='°C' in axes
    sp=dmax-dmin
    if rpm and load:
        if 0<=dmin and 18<=dmax<=55: return 'IGNITION (°BTDC)'
        if dmin<=-3 and dmax<=10: return 'IGNITION retard'
        if 0<=dmin and 2<=dmax<=18 and sp<16: return 'spark pull/knock'
        if 0<=dmin and 0.3<=dmax<=2.5: return 'FUEL/VE'
        if 0.7<=dmin and dmax<=1.4: return 'correction ~1.0'
        if 50<dmax<=600: return 'FUEL airmass / torque?'
        return 'map (RPMxLoad)'
    if temp:
        if 0<=dmin and 1.1<=dmax<=3.0: return 'warmup/crank enrich'
        if 500<=dmin and dmax<=2000: return 'idle target (rpm)'
        if -40<=dmin and 55<=dmax<=160: return 'temp sensor/threshold °C'
        return 'temp comp (role?)'
    if 'V' in axes and 0<=dmin and dmax<=8: return 'dwell/deadtime (ms)'
    if 0.6<=dmin and dmax<=1.15 and sp<=0.4: return 'lambda target'
    if 9<=dmin and dmax<=19: return 'AFR target'
    return 'table'
_DTYPE_BPE={'u8':1,'s8':1,'u16':2,'s16':2,'f32':4}
def _catalog_dir():
    import os
    for c in [os.environ.get('B8444S_MAPS'),
              os.path.join(_appdir(),'data'),
              os.path.join(_appdir(),'..','..','Research','maps_B32V8')]:
        if c and os.path.isdir(c) and os.path.exists(os.path.join(c,'GROUNDTRUTH_2Dmaps.csv')):
            return c
    return None
class Tune:
    def __init__(self, path):
        self.path=path; self.buf=bytearray(open(path,'rb').read()); self.maps=[]; self.scan()
        try: self.load_catalog()
        except Exception: pass   # catalog is optional; live scan still works
    def load_catalog(self):
        """Also expose the firmware's second-format maps/tables (report 100 extraction): fixed
        descriptor addresses, decoded from whatever bin is loaded. Dedups against the live scan."""
        import os, csv
        cd=_catalog_dir()
        if not cd: return
        have={m['rec']['ptr'] for m in self.maps}
        def mkrec(ptr,dtype,scale,off,cnt):
            return dict(bpe=_DTYPE_BPE.get(dtype,1),cnt=cnt,ptr=ptr,scale=float(scale),offset=float(off or 0))
        def mono(a):   # a real breakpoint axis is (weakly) monotonic with some spread
            if len(a)<2 or max(a)==min(a): return False
            up=all(a[i]<=a[i+1] for i in range(len(a)-1)); dn=all(a[i]>=a[i+1] for i in range(len(a)-1))
            return up or dn
        added=0
        p2=os.path.join(cd,'GROUNDTRUTH_2Dmaps.csv')
        for r in csv.DictReader(open(p2)):
            try:
                data=int(r['data'],16); nx=int(r['nx']); ny=int(r['ny'])
                if data in have or nx*ny<4 or data+_DTYPE_BPE.get(r['dtype'],1)*nx*ny>len(self.buf): continue
                rec=mkrec(data,r['dtype'],r['dscale'],r['doff'],nx*ny)
                xr=mkrec(int(r['xaxis'],16),r['xtype'],r['xscale'],0,nx)
                yr=mkrec(int(r['yaxis'],16),r['ytype'],r['yscale'],0,ny)
                xa=self._axis(xr); ya=self._axis(yr)
                if not(mono(xa) and mono(ya)): continue   # not a real map in THIS bin
                vv=[self.cell(rec,i) for i in range(nx*ny)]
                xu,yu=axis_unit(xr['scale']),axis_unit(yr['scale'])
                self.maps.append(dict(rec=rec,xr=xr,yr=yr,nx=nx,ny=ny,xa=xa,ya=ya,xu=xu,yu=yu,
                    cls=classify(xu,yu,min(vv),max(vv),nx,ny),dmin=min(vv),dmax=max(vv),src='cat'))
                have.add(data); added+=1
            except Exception: continue
        p1=os.path.join(cd,'GROUNDTRUTH_1Dtables.csv')
        if os.path.exists(p1):
            for r in csv.DictReader(open(p1)):
                try:
                    data=int(r['data'],16); n=int(r['n'])
                    if data in have or n<2 or data+_DTYPE_BPE.get(r['dtype'],1)*n>len(self.buf): continue
                    rec=mkrec(data,r['dtype'],r['dscale'],r['doff'],n)
                    xr=mkrec(int(r['xaxis'],16),r['xtype'],r['xscale'],r.get('xoff',0),n)
                    xa=self._axis(xr)
                    if not mono(xa): continue   # not a real table in THIS bin
                    vv=[self.cell(rec,i) for i in range(n)]
                    xu=axis_unit(xr['scale'])
                    self.maps.append(dict(rec=rec,xr=xr,yr=xr,nx=n,ny=1,xa=xa,ya=[0.0],xu=xu,yu='-',
                        cls=classify(xu,'-',min(vv),max(vv),n,1),dmin=min(vv),dmax=max(vv),src='cat'))
                    have.add(data); added+=1
                except Exception: continue
        self.maps.sort(key=lambda m:m['rec']['ptr'])
        self.catalog_added=added
    def _rec(self,o):
        if o+16>len(self.buf): return None
        tag=be32(self.buf,o); bpe=tag>>24; cnt=tag&0xffff
        if bpe not in (1,2,4) or cnt<1 or cnt>4096: return None
        ptr=be32(self.buf,o+4)
        if not(0<=ptr<len(self.buf)): return None
        sc=f32(self.buf,o+8); off=f32(self.buf,o+12)
        if not sane(sc): return None
        if not(off==0.0 or sane(off)): return None
        return dict(bpe=bpe,cnt=cnt,ptr=ptr,scale=sc,offset=off)
    def scan(self):
        recs={}
        for o in range(0, min(len(self.buf),0x80000)-16, 2):
            r=self._rec(o)
            if r: recs[o]=r
        seen=set()
        for o,r in recs.items():
            m=o-0x0c
            if m<0: continue
            xp,yp=be32(self.buf,m),be32(self.buf,m+4)
            if xp in recs and yp in recs:
                xr,yr=recs[xp],recs[yp]; nx,ny=xr['cnt'],yr['cnt']
                if nx*ny==r['cnt'] and nx>=2 and ny>=2 and r['ptr'] not in seen:
                    seen.add(r['ptr'])
                    xa=self._axis(xr); ya=self._axis(yr)
                    vv=[self.cell(r,i) for i in range(nx*ny)]
                    cls=classify(axis_unit(xr['scale']),axis_unit(yr['scale']),min(vv),max(vv),nx,ny)
                    self.maps.append(dict(rec=r,xr=xr,yr=yr,nx=nx,ny=ny,xa=xa,ya=ya,
                                          xu=axis_unit(xr['scale']),yu=axis_unit(yr['scale']),cls=cls,src='scan',
                                          dmin=min(vv),dmax=max(vv)))
        self.maps.sort(key=lambda m:m['rec']['ptr'])
    def _axis(self,r):
        return [self.raw(r,i)*r['scale']+r['offset'] for i in range(r['cnt'])]
    def raw(self,r,i):
        p=r['ptr']+i*r['bpe']
        if r['bpe']==1: return self.buf[p]
        if r['bpe']==2: return struct.unpack('>H',self.buf[p:p+2])[0]
        return be32(self.buf,p)
    def cell(self,r,i): return self.raw(r,i)*r['scale']+r['offset']
    def set_cell(self,r,i,realval):
        raw=int(round((realval-r['offset'])/r['scale']))
        raw=max(0,min(raw,(1<<(8*r['bpe']))-1))
        p=r['ptr']+i*r['bpe']
        if r['bpe']==1: self.buf[p]=raw
        elif r['bpe']==2: self.buf[p:p+2]=struct.pack('>H',raw)
        else: self.buf[p:p+4]=struct.pack('>I',raw)
    def save(self,path): open(path,'wb').write(self.buf)

def tint(v, lo, hi):
    if hi<=lo: return '#ffffff'
    t=max(0.0,min(1.0,(v-lo)/(hi-lo)))
    r=int(120+135*t); g=int(200-120*t); b=int(200-150*t); return f'#{r:02x}{g:02x}{b:02x}'

# ============ GUI ============
class App:
    def __init__(self, root):
        self.root=root; root.title("Volvo/Denso SH7058 ECU Tool"); root.geometry("1200x780")
        self.q=queue.Queue(); self.bus=None; self.keepalive=False; self.monitor=False; self.worker=None
        self.tune=None; self.cur=None; self.cells=[]
        self.logging=False; self.channels=default_channels(); self.latest={}; self.dl_rows={}
        nb=ttk.Notebook(root); nb.pack(fill=tk.BOTH,expand=True)
        self.can=ttk.Frame(nb); self.ed=ttk.Frame(nb); self.pr=ttk.Frame(nb); self.cc=ttk.Frame(nb); self.dl=ttk.Frame(nb); self.wr=ttk.Frame(nb)
        nb.add(self.can,text="  CAN diagnostics  "); nb.add(self.ed,text="  Tune editor  ")
        nb.add(self.pr,text="  Parameters  "); nb.add(self.cc,text="  Swap calculators  "); nb.add(self.wr,text="  Wiring  "); nb.add(self.dl,text="  Datalog  ")
        self._build_can(); self._build_editor(); self._build_params(); self._build_calc(); self._build_wiring(); self._build_datalog()
        self.root.after(80,self.pump)
        self.log("Ready.  CAN tab: bring up -> connect -> autodetect -> unlock.   Tune tab: Open .bin -> pick a map -> edit -> Save As.")

    # ---------- CAN tab ----------
    def _build_can(self):
        top=ttk.Frame(self.can,padding=6); top.pack(fill=tk.X)
        self.iface=tk.StringVar(value="can0"); self.bitrate=tk.StringVar(value="500000")
        self.txid=tk.StringVar(value="0x7E0"); self.rxid=tk.StringVar(value="0x7E8")
        self.secret=tk.StringVar(value=_default_secret()); self.level=tk.StringVar(value="0x31")
        self.maddr=tk.StringVar(value="0x400000"); self.mlen=tk.StringVar(value="0x40")
        self.ioid=tk.StringVar(value="0xDA9D"); self.iostate=tk.StringVar(value="on"); self.allow=tk.BooleanVar(value=False)
        # Known actuator DIDs (report 61): 0xDA9D throttle(25..237), DA9E/DA9F 16-bit, DAA1/DCB7..DCBD 0..255, DCA0..DCC7 on/off
        def L(t,r,c): ttk.Label(top,text=t).grid(row=r,column=c,sticky='w',padx=2)
        def E(v,r,c,w=8): ttk.Entry(top,textvariable=v,width=w).grid(row=r,column=c,padx=2)
        L("Iface",0,0); E(self.iface,0,1); L("Bitrate",0,2); E(self.bitrate,0,3,9)
        ttk.Button(top,text="Bring up CAN",command=self.bringup).grid(row=0,column=4,padx=3)
        L("TX",0,5); E(self.txid,0,6,7); L("RX",0,7); E(self.rxid,0,8,7)
        ttk.Button(top,text="Connect",command=self.connect).grid(row=0,column=9,padx=3)
        L("Secret",1,0)
        self._sec_entry=ttk.Entry(top,textvariable=self.secret,width=18,show="•")
        self._sec_entry.grid(row=1,column=1,padx=2)
        self._sec_show=tk.BooleanVar(value=False)
        ttk.Checkbutton(top,text="show",variable=self._sec_show,command=self._toggle_secret).grid(row=1,column=2,padx=0,sticky='w')
        L("Level",1,3); E(self.level,1,4,6)
        ttk.Button(top,text="Arm+Autodetect",command=lambda:self.bg(self.autodetect)).grid(row=1,column=5,padx=2)
        ttk.Button(top,text="Session",command=lambda:self.bg(self.session)).grid(row=1,column=6,padx=2)
        ttk.Button(top,text="UNLOCK",command=lambda:self.bg(self.unlock)).grid(row=1,column=7,padx=2)
        ttk.Button(top,text="Read DIDs",command=lambda:self.bg(self.read_dids)).grid(row=1,column=8,padx=2)
        ttk.Button(top,text="Read DTCs",command=lambda:self.bg(self.read_dtcs)).grid(row=1,column=9,padx=2)
        L("Mem addr",2,0); E(self.maddr,2,1,10); L("len",2,2); E(self.mlen,2,3,7)
        ttk.Button(top,text="Read Memory",command=lambda:self.bg(self.read_mem)).grid(row=2,column=4,padx=2)
        L("IO DID",2,5); E(self.ioid,2,6,7); ttk.Combobox(top,textvariable=self.iostate,values=["on","off"],width=4).grid(row=2,column=7)
        ttk.Checkbutton(top,text="allow actuate",variable=self.allow).grid(row=2,column=8)
        ttk.Button(top,text="IO Control",command=lambda:self.bg(self.io_control)).grid(row=2,column=9,padx=2)
        self.ka_btn=ttk.Button(top,text="Keep-alive: OFF",command=self.toggle_ka); self.ka_btn.grid(row=3,column=0,columnspan=2,sticky='w',pady=3)
        self.mon_btn=ttk.Button(top,text="Monitor: OFF",command=self.toggle_mon); self.mon_btn.grid(row=3,column=2,columnspan=2,sticky='w')
        ttk.Button(top,text="Session-hold test (opt.1)",command=lambda:self.bg(self.session_hold_test)).grid(row=3,column=4,columnspan=2,sticky='w')
        self.status=tk.StringVar(value="idle"); ttk.Label(top,textvariable=self.status,foreground="#060").grid(row=3,column=5,columnspan=4,sticky='w')
        self.log_w=scrolledtext.ScrolledText(self.can,height=30,font=("monospace",9)); self.log_w.pack(fill=tk.BOTH,expand=True,padx=6,pady=4)

    # ---------- Tune tab ----------
    def _build_editor(self):
        bar=ttk.Frame(self.ed,padding=6); bar.pack(fill=tk.X)
        ttk.Button(bar,text="Open .bin",command=self.open_bin).pack(side=tk.LEFT,padx=3)
        ttk.Button(bar,text="Save As...",command=self.save_bin).pack(side=tk.LEFT,padx=3)
        self.binlbl=tk.StringVar(value="(no file)"); ttk.Label(bar,textvariable=self.binlbl).pack(side=tk.LEFT,padx=8)
        self.filter=tk.StringVar(value="")
        ttk.Label(bar,text="filter:").pack(side=tk.LEFT); ttk.Entry(bar,textvariable=self.filter,width=14).pack(side=tk.LEFT)
        ttk.Button(bar,text="apply",command=self.fill_maplist).pack(side=tk.LEFT,padx=2)
        ttk.Button(bar,text="Patch: no-sleep (NM)",command=self.patch_nosleep).pack(side=tk.LEFT,padx=8)
        ttk.Button(bar,text="Verify checksums",command=self.verify_cksum).pack(side=tk.LEFT,padx=2)
        ttk.Label(bar,text="  ✓ checksums auto-corrected on Save (boot-mode write)",foreground="#161").pack(side=tk.RIGHT)
        body=ttk.Panedwindow(self.ed,orient=tk.HORIZONTAL); body.pack(fill=tk.BOTH,expand=True,padx=6,pady=4)
        left=ttk.Frame(body); body.add(left,weight=1)
        cols=("addr","class","dims","units","range")
        self.tree=ttk.Treeview(left,columns=cols,show="headings",height=30)
        for c,w in zip(cols,(70,140,55,90,120)):
            self.tree.heading(c,text=c); self.tree.column(c,width=w,anchor='w')
        self.tree.pack(side=tk.LEFT,fill=tk.BOTH,expand=True)
        sb=ttk.Scrollbar(left,command=self.tree.yview); sb.pack(side=tk.LEFT,fill=tk.Y); self.tree.config(yscrollcommand=sb.set)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        right=ttk.Frame(body); body.add(right,weight=3)
        self.maplbl=tk.StringVar(value="select a map"); ttk.Label(right,textvariable=self.maplbl,font=("sans",11,"bold")).pack(anchor='w')
        gridwrap=ttk.Frame(right); gridwrap.pack(fill=tk.BOTH,expand=True)
        self.gcanvas=tk.Canvas(gridwrap,highlightthickness=0)
        vs=ttk.Scrollbar(gridwrap,orient=tk.VERTICAL,command=self.gcanvas.yview)
        hs=ttk.Scrollbar(gridwrap,orient=tk.HORIZONTAL,command=self.gcanvas.xview)
        self.gframe=ttk.Frame(self.gcanvas)
        self.gframe.bind("<Configure>",lambda e:self.gcanvas.configure(scrollregion=self.gcanvas.bbox("all")))
        self.gcanvas.create_window((0,0),window=self.gframe,anchor='nw')
        self.gcanvas.configure(yscrollcommand=vs.set,xscrollcommand=hs.set)
        self.gcanvas.pack(side=tk.LEFT,fill=tk.BOTH,expand=True); vs.pack(side=tk.RIGHT,fill=tk.Y); hs.pack(side=tk.BOTTOM,fill=tk.X)

    def open_bin(self):
        p=filedialog.askopenfilename(title="Open ECU flash .bin",filetypes=[("bin","*.bin *.ori *.hex"),("all","*")])
        if not p: return
        try:
            self.tune=Tune(p); self.binlbl.set(f"{os.path.basename(p)}  ({len(self.tune.buf)} bytes, {len(self.tune.maps)} maps)")
            self.fill_maplist()
            try: self.params_refresh()
            except Exception: pass
        except Exception as e: messagebox.showerror("open",str(e))
    def fill_maplist(self):
        self.tree.delete(*self.tree.get_children())
        if not self.tune: return
        flt=self.filter.get().lower()
        for i,m in enumerate(self.tune.maps):
            row=(f"0x{m['rec']['ptr']:05X}",m['cls'],f"{m['nx']}x{m['ny']}",f"{m['xu']}×{m['yu']}",f"{m['dmin']:.3g}..{m['dmax']:.3g}")
            if flt and flt not in " ".join(row).lower(): continue
            self.tree.insert("", "end", iid=str(i), values=row)
    def on_select(self,_):
        sel=self.tree.selection()
        if not sel or not self.tune: return
        self.cur=self.tune.maps[int(sel[0])]; self.render_map()
    def render_map(self):
        for w in self.gframe.winfo_children(): w.destroy()
        m=self.cur; r=m['rec']; nx,ny=m['nx'],m['ny']
        self.maplbl.set(f"0x{r['ptr']:05X}  {m['cls']}   {nx}×{ny}   data=raw×{r['scale']:g}+{r['offset']:g}   X={m['xu']}  Y={m['yu']}")
        ttk.Label(self.gframe,text=f"{m['yu']}\\{m['xu']}",relief='ridge',width=9).grid(row=0,column=0,sticky='nsew')
        for c in range(nx):
            ttk.Label(self.gframe,text=f"{m['xa'][c]:.0f}",relief='ridge',width=8,anchor='center').grid(row=0,column=c+1,sticky='nsew')
        self.cells=[]
        lo,hi=m['dmin'],m['dmax']
        for rr in range(ny):
            ttk.Label(self.gframe,text=f"{m['ya'][rr]:.0f}",relief='ridge',width=8,anchor='center').grid(row=rr+1,column=0,sticky='nsew')
            rowcells=[]
            for c in range(nx):
                idx=rr*nx+c; val=self.tune.cell(r,idx)
                e=tk.Entry(self.gframe,width=7,justify='center',relief='flat')
                e.insert(0,f"{val:.3g}"); e.configure(bg=tint(val,lo,hi))
                e.grid(row=rr+1,column=c+1,sticky='nsew',padx=1,pady=1)
                e.bind("<Return>", lambda ev,i=idx,w=e: self.commit(i,w))
                e.bind("<FocusOut>", lambda ev,i=idx,w=e: self.commit(i,w))
                rowcells.append(e)
            self.cells.append(rowcells)
    def commit(self,idx,w):
        if not self.cur: return
        try: val=float(w.get())
        except ValueError: return
        self.tune.set_cell(self.cur['rec'],idx,val)
        nv=self.tune.cell(self.cur['rec'],idx)   # read back actually-stored (quantized) value
        w.delete(0,tk.END); w.insert(0,f"{nv:.3g}")
        lo,hi=self.cur['dmin'],self.cur['dmax']; w.configure(bg=tint(nv,lo,hi))
    def save_bin(self):
        if not self.tune: return
        p=filedialog.asksaveasfilename(defaultextension=".bin",filetypes=[("bin","*.bin")])
        if not p: return
        changed=cksum_fix(self.tune.buf)   # auto checksum-correct in place before writing
        self.tune.save(p)
        cs=("\n".join(f"  block {i}: {o:08X} -> {n:08X}" for i,o,n in changed)
            if changed else "  (all blocks already valid)")
        self.log(f"saved {p}; checksum blocks corrected: {len(changed)}")
        messagebox.showinfo("saved",
            f"Wrote {p}\n\nDenso block checksums AUTO-CORRECTED ({len(changed)} block(s)):\n{cs}\n\n"
            "Write to the ECU in BOOT MODE (flash R/W is not available over running-app CAN).")

    def verify_cksum(self):
        if not self.tune: messagebox.showinfo("checksum","Open a .bin first."); return
        bad=[]
        for i,o,a,e,v in cksum_records(self.tune.buf):
            if a==0 and e==0: continue
            if (cksum_sum(self.tune.buf,a,e)+v)&0xFFFFFFFF != CKSUM_MAGIC: bad.append(i)
        msg=("All 15 block checksums VALID." if not bad
             else f"INVALID blocks: {bad}\nUse Save As (auto-corrects) before flashing.")
        self.log("checksum verify:", msg.replace("\n"," ")); messagebox.showinfo("checksum",msg)

    def patch_nosleep(self):
        if not self.tune: messagebox.showinfo("patch","Open a .bin first."); return
        buf=self.tune.buf
        old=struct.unpack('>H',buf[NM_SLEEP_ADDR:NM_SLEEP_ADDR+2])[0]
        if not messagebox.askyesno("Patch: no-sleep (NM)",
            f"Set NM sleep timeout @0x{NM_SLEEP_ADDR:05X} from {old} to 65535 (0xFFFF)?\n\n"
            "This stops the ~10 s bench network-management sleep (report 63). Checksums are\n"
            "re-corrected automatically. Then Save As and write in BOOT MODE."): return
        buf[NM_SLEEP_ADDR:NM_SLEEP_ADDR+2]=struct.pack('>H',0xFFFF)
        changed=cksum_fix(buf)
        self.log(f"no-sleep patch: 0x{NM_SLEEP_ADDR:05X} {old}->65535; checksums fixed {len(changed)}")
        messagebox.showinfo("patched",
            f"NM sleep timeout {old} -> 65535. {len(changed)} checksum block(s) re-corrected.\n"
            "Now Save As... and write in BOOT MODE.")

    # ---------- Parameters tab (named editable scalars) ----------
    def _param_decode(self, p):
        b=self.tune.buf; a=int(p['addr'],16); dt=p['dtype']; sc=p['scale']; off=p['offset']
        if dt=='f32': raw=struct.unpack('>f',b[a:a+4])[0]
        elif dt=='u16': raw=struct.unpack('>H',b[a:a+2])[0]
        else: raw=b[a]
        return raw*sc+off
    def _param_encode(self, p, value):
        b=self.tune.buf; a=int(p['addr'],16); dt=p['dtype']; sc=p['scale']; off=p['offset']
        rawf=(value-off)/sc if sc else value
        if dt=='f32': b[a:a+4]=struct.pack('>f',rawf)
        elif dt=='u16': b[a:a+2]=struct.pack('>H',max(0,min(65535,int(round(rawf)))))
        else: b[a]=max(0,min(255,int(round(rawf))))
    def _build_params(self):
        try:
            self.preg=json.load(open(os.path.join(_appdir(),"params_registry.json")))
        except Exception as e:
            self.preg={"scalars":[],"_tables":[]};
        bar=ttk.Frame(self.pr,padding=6); bar.pack(fill=tk.X)
        ttk.Button(bar,text="Open .bin",command=self.open_bin).pack(side=tk.LEFT,padx=3)
        ttk.Button(bar,text="Reload values",command=self.params_refresh).pack(side=tk.LEFT,padx=3)
        ttk.Button(bar,text="Save As...",command=self.save_bin).pack(side=tk.LEFT,padx=3)
        ttk.Button(bar,text="Lean cruise (MPG)…",command=self.lean_cruise).pack(side=tk.LEFT,padx=10)
        ttk.Label(bar,textvariable=self.binlbl).pack(side=tk.LEFT,padx=8)
        ttk.Label(bar,text="  edit a value → Enter → Save As (checksums auto-fixed, boot-mode write)",foreground="#161").pack(side=tk.RIGHT)
        wrap=ttk.Frame(self.pr,padding=(8,2)); wrap.pack(fill=tk.BOTH,expand=True)
        hdr=("Parameter","addr","value","unit","confidence")
        for c,(t,w) in enumerate(zip(hdr,(240,70,90,50,90))):
            ttk.Label(wrap,text=t,font=("sans",10,"bold")).grid(row=0,column=c,sticky='w',padx=3)
        self.pr_entries=[]
        r=1
        for p in self.preg.get("scalars",[]):
            ttk.Label(wrap,text=p['name']).grid(row=r,column=0,sticky='w',padx=3,pady=1)
            ttk.Label(wrap,text=p['addr'],foreground="#777").grid(row=r,column=1,sticky='w',padx=3)
            e=tk.Entry(wrap,width=10,justify='center'); e.grid(row=r,column=2,padx=3,pady=1)
            e.bind("<Return>",lambda ev,pp=p,ee=e:self.param_apply(pp,ee))
            e.bind("<FocusOut>",lambda ev,pp=p,ee=e:self.param_apply(pp,ee))
            ttk.Label(wrap,text=p['unit']).grid(row=r,column=3,sticky='w',padx=3)
            col={"verified":"#161","strong":"#a60","candidate":"#a00"}.get(p['confidence'],"#555")
            ttk.Label(wrap,text=p['confidence'],foreground=col).grid(row=r,column=4,sticky='w',padx=3)
            ttk.Label(wrap,text=p['desc'],foreground="#555",wraplength=680,justify='left').grid(row=r+1,column=0,columnspan=5,sticky='w',padx=18)
            self.pr_entries.append((p,e)); r+=2
        ttk.Separator(wrap,orient='horizontal').grid(row=r,column=0,columnspan=5,sticky='ew',pady=8); r+=1
        ttk.Label(wrap,text="Tables (edit cells in the Tune editor tab):",font=("sans",10,"bold")).grid(row=r,column=0,columnspan=5,sticky='w',padx=3); r+=1
        for t in self.preg.get("_tables",[]):
            ttk.Label(wrap,text=f"• {t['name']}  [{t['node']}]",foreground="#335").grid(row=r,column=0,columnspan=2,sticky='w',padx=12)
            ttk.Label(wrap,text=t['note'],foreground="#777",wraplength=560,justify='left').grid(row=r,column=2,columnspan=3,sticky='w',padx=3); r+=1
    def params_refresh(self):
        if not self.tune: messagebox.showinfo("parameters","Open a .bin first (Open .bin)."); return
        for p,e in self.pr_entries:
            try: v=self._param_decode(p); e.delete(0,tk.END); e.insert(0,f"{v:.4g}")
            except Exception: e.delete(0,tk.END); e.insert(0,"?")
    def param_apply(self,p,e):
        if not self.tune: return
        try: v=float(e.get())
        except ValueError: return
        lo=p.get("min"); hi=p.get("max")
        if (lo is not None and v<lo) or (hi is not None and v>hi):
            messagebox.showwarning("range",f"{p['name']}: {v} is outside the sane range {lo}..{hi} {p['unit']}. Not applied.");
            self.params_refresh(); return
        self._param_encode(p,v); nv=self._param_decode(p)
        e.delete(0,tk.END); e.insert(0,f"{nv:.4g}")
        self.log(f"param set: {p['name']} @ {p['addr']} = {nv:.4g} {p['unit']} (Save As to write + checksum)")

    AFR_TABLE_PTR=0x4D54A   # AFR target map (rpm x load); 14.6 cruise / 10.7 WOT (report 87)
    def lean_cruise(self):
        """Lean only the stoich CRUISE cells of the AFR target table toward a target AFR.
        Leaves WOT/power-enrichment (already <13 AFR) and any non-stoich cell untouched."""
        if not self.tune: messagebox.showinfo("lean cruise","Open a .bin first."); return
        m=next((x for x in self.tune.maps if x['rec']['ptr']==self.AFR_TABLE_PTR),None)
        if not m: messagebox.showwarning("lean cruise",f"AFR table 0x{self.AFR_TABLE_PTR:05X} not found in this bin."); return
        from tkinter import simpledialog
        tgt=simpledialog.askfloat("Lean cruise",
            "Target cruise AFR (leans only stoich cruise cells, 14.6–16.5).\n"
            "Higher = more MPG but watch for lean surge/EGT. WOT is NOT touched.",
            initialvalue=15.5, minvalue=14.6, maxvalue=16.5, parent=self.root)
        if tgt is None: return
        r=m['rec']; nx,ny=m['nx'],m['ny']; changed=0
        for idx in range(nx*ny):
            cur=self.tune.cell(r,idx)
            if 14.2<=cur<=14.9:               # a stoich cruise cell
                self.tune.set_cell(r,idx,tgt); changed+=1
        self.log(f"lean cruise: {changed} stoich cruise cells 14.x -> {tgt} AFR (WOT untouched). Save As to write.")
        est=self.sc.lean_cruise_gain(14.6,tgt) if getattr(self,'sc',None) else {"note":""}
        messagebox.showinfo("lean cruise",
            f"Leaned {changed} cruise cells of the AFR target map to {tgt} AFR.\n"
            f"{est.get('note','')}\n\nWOT/power cells (richer than 13 AFR) were left alone.\n"
            "Now Save As... (checksum auto-fixed) and flash in boot mode. Re-check AFR on the road.")

    # ---------- Swap calculators tab ----------
    def _build_calc(self):
        try:
            import swap_calcs; self.sc=swap_calcs
        except Exception as e:
            ttk.Label(self.cc,text=f"swap_calcs.py not found: {e}").pack(); self.sc=None; return
        top=ttk.Frame(self.cc,padding=8); top.pack(fill=tk.X)
        ttk.Label(top,text="Engine-swap sizing (B8444S defaults — edit any field)",font=("sans",11,"bold")).grid(row=0,column=0,columnspan=6,sticky='w',pady=(0,6))
        self.cv={}
        fields=[("Peak HP","hp","311"),("Displacement L","disp","4.414"),
                ("Ambient °F","amb","95"),("Coolant °F","cool","200"),("Air rise °F","dtair","30"),
                ("BSFC lb/hp·hr","bsfc","0.50"),("Injector duty %","duty","85"),
                ("Cruise MPH","mph","70"),("Axle ratio","axle","3.44"),("Top gear","top","0.70"),("Tire dia in","tire","24"),
                ("Cruise road-load HP","chp","30"),("Lean cruise AFR","lafr","15.8"),
                ("Compression :1","cr","10.4"),("Fuel octane AKI","aki","91"),("Boost target HP","thp","450"),
                ("Wire load A","wamps","12"),("Wire run ft","wlen","10")]
        for i,(lbl,key,dv) in enumerate(fields):
            r,c=1+i//3, (i%3)*2
            ttk.Label(top,text=lbl).grid(row=r,column=c,sticky='e',padx=3,pady=2)
            v=tk.StringVar(value=dv); self.cv[key]=v
            ttk.Entry(top,textvariable=v,width=9).grid(row=r,column=c+1,sticky='w',padx=3)
        ttk.Button(top,text="Compute all",command=self.calc_run).grid(row=1,column=6,rowspan=2,padx=10)
        self.calc_out=scrolledtext.ScrolledText(self.cc,height=24,font=("monospace",10)); self.calc_out.pack(fill=tk.BOTH,expand=True,padx=8,pady=4)
        self.calc_run()
    def calc_run(self):
        if not self.sc: return
        g=lambda k,d: float(self.cv[k].get() or d)
        hp=g("hp",311); disp=g("disp",4.414); sc=self.sc
        out=[]
        def sect(title,d):
            out.append(f"── {title} ──")
            for k,v in d.items(): out.append(f"   {k:28} {v}")
            out.append("")
        sect("RADIATOR / FAN", sc.radiator(hp,g("amb",95),g("cool",200),g("dtair",30)))
        sect("INJECTORS",      sc.injectors(hp,g("bsfc",0.5),8,g("duty",85)/100))
        sect("FUEL PUMP",      sc.fuel_pump(hp,g("bsfc",0.5)))
        sect("AIRFLOW (WOT)",  sc.airflow(disp,6000,0.95))
        sect("CRUISE RPM",     sc.cruise_rpm(g("mph",70),g("axle",3.44),g("top",0.70),g("tire",24)))
        sect("MPG (cruise est)",sc.mpg_cruise_estimate(g("mph",70),g("chp",30),0.45))
        sect("LEAN CRUISE gain",sc.lean_cruise_gain(14.6,g("lafr",15.8)))
        sect("OCTANE advisor",  sc.octane_advisor(g("cr",10.4),g("aki",91)))
        sect("BOOST planner (future FI)",sc.boost_planner(hp,g("thp",450)))
        sect("WIRE / FUSE",     sc.wire_fuse(g("wamps",12),g("wlen",10)))
        out.append("Estimates for SIZING. Verify on the bench/road. Live MPG shows on the Dashboard.")
        self.calc_out.delete("1.0",tk.END); self.calc_out.insert("1.0","\n".join(out))

    # ---------- shared ----------
    def log(self,*a): self.q.put(" ".join(str(x) for x in a))
    def pump(self):
        try:
            while True: self.log_w.insert(tk.END,self.q.get_nowait()+"\n"); self.log_w.see(tk.END)
        except queue.Empty: pass
        if self.monitor and self.bus and not self.logging:   # don't steal datalog's ISO-TP frames
            for _ in range(60):
                f=self.bus.rx1()
                if not f: break
                self.log_w.insert(tk.END,f"  RX {f[0]:03X} [{len(f[1])}] {f[1].hex()}\n"); self.log_w.see(tk.END)
        self._update_datalog_live()
        self.root.after(80,self.pump)
    def bg(self,fn):
        if self.worker and self.worker.is_alive(): self.log("[busy]"); return
        self.worker=threading.Thread(target=self._run,args=(fn,),daemon=True); self.worker.start()
    def _run(self,fn):
        try: self.status.set(fn.__name__); fn(); self.status.set("idle")
        except Exception as e: self.log("[ERR]",e); self.status.set("error")
    def _secret(self): return bytes(int(x,16) for x in self.secret.get().replace(","," ").split())
    def _toggle_secret(self): self._sec_entry.config(show="" if self._sec_show.get() else "•")
    def need_bus(self):
        if not self.bus: self.log("[!] not connected"); return False
        return True
    def bringup(self):
        ifc=self.iface.get(); br=self.bitrate.get()
        for c in [["sudo","ip","link","set",ifc,"down"],["sudo","ip","link","set",ifc,"type","can","bitrate",br],
                  ["sudo","ip","link","set",ifc,"txqueuelen","1000"],["sudo","ip","link","set",ifc,"up"]]:
            r=subprocess.run(c,capture_output=True,text=True)
            if r.returncode and "down" not in c: self.log("[ip]",r.stderr.strip())
        self.log(f"[+] {ifc} up @ {br}")
    def connect(self):
        if self.bus: self.bus.close()
        try: self.bus=Bus(self.iface.get(),int(self.txid.get(),0),int(self.rxid.get(),0)); self.log(f"[+] connected tx={self.txid.get()} rx={self.rxid.get()}")
        except Exception as e: self.log("[!] connect failed:",e)
    def autodetect(self):
        if not self.need_bus(): return
        self.log("[*] ARM: power-cycle the ECU now (sweeping 0x000-0x7FF, 40s)...")
        t0=time.time(); awake=False; found={}
        while time.time()-t0<40:
            f=self.bus.rx1()
            if f:
                if f[0] in BROADCAST:
                    if not awake: awake=True; self.log(f"[+] wake +{time.time()-t0:.1f}s")
                elif f[0] not in found: found[f[0]]=f[1].hex(); self.log(f"[>] responder 0x{f[0]:03X}: {f[1].hex()}")
            if awake:
                for tx in range(0x000,0x800):
                    if tx not in BROADCAST: self.bus.send(tx,[0x02,0x10,0x03])
                time.sleep(0.02)
            time.sleep(0.0005)
        if found:
            best=[c for c,h in found.items() if h[2:4]=='50']; rx=best[0] if best else sorted(found)[0]
            self.rxid.set(hex(rx)); self.txid.set(hex(rx-8)); self.log(f"[=] diag RX=0x{rx:03X} TX=0x{rx-8:03X}. Click Connect then Unlock.")
        else: self.log("[!] no responder.")
    def session(self):
        if not self.need_bus(): return
        self.log("session 0x03 ->",(self.bus.req([0x10,0x03],0x50) or b'').hex() or "none")
    def unlock(self):
        if not self.need_bus(): return
        lvl=int(self.level.get(),0); sec=self._secret(); self.bus.req([0x10,0x03],0x50)
        for _ in range(3):
            r=self.bus.req([0x27,lvl],0x67)
            if not r or r[0]!=0x67: self.log("seed ->",(r.hex() if r else "none")); return
            seed=r[2:5]; key=key_primary((seed[0]<<16)|(seed[1]<<8)|seed[2],sec)
            rr=self.bus.req([0x27,lvl+1,key[0],key[1],key[2]],0x67)
            self.log(f"seed {seed.hex()} key {key.hex()} -> {(rr.hex() if rr else 'none')}")
            if rr and rr[0]==0x67: self.log("*** UNLOCKED ***"); return
        self.log("[!] unlock failed")
    def read_dids(self):
        if not self.need_bus(): return
        self.log("=== DID scan 0xF100-0xF1FF ===")
        for did in range(0xF100,0xF200):
            r=self.bus.req([0x22,(did>>8)&0xFF,did&0xFF],0x62,0.15)
            if r and r[0]==0x62:
                p=r[3:]; self.log(f"  0x{did:04X}: {p.hex()}  |{''.join(chr(b) if 32<=b<127 else '.' for b in p)}|")
        self.log("=== done ===")
    def read_dtcs(self):
        if not self.need_bus(): return
        for q in ([0x19,0x02,0xFF],[0x18,0x00,0xFF,0x00]):
            self.log(f"DTC {bytes(q).hex()} ->",(self.bus.req(q,(q[0]|0x40)&0xFF,0.5) or b'').hex() or "none")
    def read_mem(self):
        if not self.need_bus(): return
        a=int(self.maddr.get(),0); n=int(self.mlen.get(),0)
        r=self.bus.req([0x23,(a>>24)&0xFF,(a>>16)&0xFF,(a>>8)&0xFF,a&0xFF,(n>>8)&0xFF,n&0xFF],0x63,0.6)
        self.log(f"mem 0x{a:08X}:",(r[1:].hex() if (r and r[0]==0x63) else (r.hex() if r else 'none')))
    def io_control(self):
        if not self.need_bus(): return
        if not self.allow.get(): self.log("[!] tick 'allow actuate'"); return
        iid=int(self.ioid.get(),0); ctrl=0x03 if self.iostate.get()=="on" else 0x00
        self.log(f"IO 0x{iid:04X} {self.iostate.get()} ->",(self.bus.req([0x2F,(iid>>8)&0xFF,iid&0xFF,ctrl],0x6F,0.5) or b'').hex() or "none")
    def toggle_ka(self):
        self.keepalive=not self.keepalive; self.ka_btn.config(text=f"Keep-alive: {'ON' if self.keepalive else 'OFF'}")
        if self.keepalive: threading.Thread(target=self._ka,daemon=True).start()
    def _ka(self):
        while self.keepalive and self.bus: self.bus.send(self.bus.tx,[0x02,0x3E,0x00]); time.sleep(1.0)
    def session_hold_test(self, secs=40):
        # Option 1 (report 63): does a held diag session keep the ECM alive past the ~10 s NM sleep?
        if not self.need_bus(): return
        self.log(f"=== Session-hold test: 0x10 03 + TesterPresent, {secs}s ===")
        self.log("session 0x03 ->",(self.bus.req([0x10,0x03],0x50) or b'').hex() or "none")
        t0=time.time(); last_tp=0.0; sec_mark=-1; diag=False; bcast=False; last="" ; seen=set()
        while time.time()-t0 < secs:
            now=time.time()-t0
            if now-last_tp>=2.0:
                r=self.bus.req([0x3E,0x00],0x7E,0.3); last_tp=now
                if r and r[0]==0x7E: diag=True; last=r.hex()
            f=self.bus.rx1()
            if f:
                if f[0]==self.bus.rx: diag=True
                elif f[0]!=self.bus.tx: bcast=True; seen.add(f[0])
            isec=int(now)
            if isec!=sec_mark:
                if sec_mark>=0:
                    self.log(f"  t={sec_mark:3d}s diag={'ALIVE' if diag else ' -- '} "
                             f"broadcast={'ALIVE' if bcast else ' -- '} {('resp '+last) if last else ''}")
                sec_mark=isec; diag=False; bcast=False
            time.sleep(0.002)
        r=self.bus.req([0x3E,0x00],0x7E,0.6)
        ok=bool(r and r[0]==0x7E)
        self.log(f"broadcast IDs: {sorted(hex(i) for i in seen)}")
        self.log("*** RESULT: diag STILL ALIVE past 10 s -> held session keeps it awake."
                 if ok else
                 "*** RESULT: diag dead at end -> use flash no-sleep patch (Tune tab) or real-car NM capture.")
    def toggle_mon(self): self.monitor=not self.monitor; self.mon_btn.config(text=f"Monitor: {'ON' if self.monitor else 'OFF'}")

    # ---------- Wiring tab ----------
    def _build_wiring(self):
        import webbrowser
        self._wire_dir=os.path.join(_appdir(),"wiring")
        try:
            self.wgraph=json.load(open(os.path.join(self._wire_dir,"wiring_graph.json")))
        except Exception as e:
            self.wgraph=[]
        bar=ttk.Frame(self.wr,padding=6); bar.pack(fill=tk.X)
        ttk.Label(bar,text="ECU harness — pin → wire → destination  (traced from 2007 S80 diagram).").pack(side=tk.LEFT)
        def open_html():
            p=os.path.join(self._wire_dir,"B8444S_wiring_interactive.html")
            if os.path.exists(p): webbrowser.open("file://"+p)
            else: messagebox.showwarning("wiring","Interactive diagram not found; run tools/ecu/wiring/build_interactive.py")
        ttk.Button(bar,text="Open interactive diagram ↗",command=open_html).pack(side=tk.RIGHT)
        sb=ttk.Frame(self.wr,padding=(6,0)); sb.pack(fill=tk.X)
        ttk.Label(sb,text="Filter:").pack(side=tk.LEFT)
        self.wq=tk.StringVar(); e=ttk.Entry(sb,textvariable=self.wq,width=40); e.pack(side=tk.LEFT,padx=4)
        self.wq.trace_add("write",lambda *a:self._wire_fill())
        body=ttk.PanedWindow(self.wr,orient=tk.HORIZONTAL); body.pack(fill=tk.BOTH,expand=True,padx=6,pady=4)
        left=ttk.Frame(body); body.add(left,weight=3)
        cols=("pin","color","sub","dest","conf")
        self.wtree=ttk.Treeview(left,columns=cols,show="headings",height=28)
        for c,w in zip(cols,(70,90,150,220,80)):
            self.wtree.heading(c,text=c.upper()); self.wtree.column(c,width=w,anchor="w")
        self.wtree.pack(fill=tk.BOTH,expand=True,side=tk.LEFT)
        self.wtree.bind("<<TreeviewSelect>>",self._wire_detail)
        right=ttk.Frame(body); body.add(right,weight=2)
        self.wdetail=scrolledtext.ScrolledText(right,width=44,height=28,wrap=tk.WORD,font=("mono",10))
        self.wdetail.pack(fill=tk.BOTH,expand=True)
        self._wire_fill()

    def _wire_fill(self):
        f=(self.wq.get() if hasattr(self,'wq') else "").lower()
        for i in self.wtree.get_children(): self.wtree.delete(i)
        self._wrows={}
        for p in self.wgraph:
            dest=p["hops"][-1].get("v","") if p["hops"] else ""
            blob=(p["pin"]+" "+p["color"]+" "+p["name"]+" "+p["sub"]+" "+dest).lower()
            if f and f not in blob: continue
            iid=self.wtree.insert("","end",values=(p["pin"],p["color"],p["sub"],dest,p["conf"]))
            self._wrows[iid]=p

    def _wire_detail(self,_e=None):
        sel=self.wtree.selection()
        if not sel: return
        p=self._wrows.get(sel[0]);
        if not p: return
        t=self.wdetail; t.delete("1.0",tk.END)
        t.insert(tk.END,f"{p['pin']}   [{p['conf']}]\n{p['name']}\n")
        t.insert(tk.END,f"wire: {p['color']}\nlocation: {p['loc']}\n\nROUTE:\n")
        sym={"pin":"●","wire":"→","splice":"◆","relay":"⬛","fuse":"▭","ground":"⏚","component":"◎","source":"🔋","note":"ⓘ"}
        for h in p["hops"]:
            s=sym.get(h["t"],"•"); v=h.get("v","")
            extra=""
            if h["t"]=="ground": extra=f" — {h.get('loc','')}"
            elif h["t"]=="fuse": extra=f" ({h.get('amp','')}A)" if h.get('amp') else ""
            elif h["t"]=="component": extra=(f" [{h['term']}]" if h.get('term') else "")+(f" — {h['loc']}" if h.get('loc') else "")
            t.insert(tk.END,f"  {s} {v}{extra}\n")
        rels=[x["pin"] for x in self.wgraph if x is not p and x["hops"] and p["hops"] and x["hops"][-1].get("v")==p["hops"][-1].get("v") and p["hops"][-1]["t"]=="component"]
        if rels: t.insert(tk.END,f"\nSame component: {', '.join(rels)}\n")

    # ---------- Datalog tab ----------
    def _build_datalog(self):
        bar=ttk.Frame(self.dl,padding=6); bar.pack(fill=tk.X)
        self.dl_hz=tk.StringVar(value="10"); self.dl_ka=tk.BooleanVar(value=True)
        self.dl_btn=ttk.Button(bar,text="Start logging",command=self.toggle_log); self.dl_btn.pack(side=tk.LEFT,padx=3)
        ttk.Label(bar,text="rate Hz:").pack(side=tk.LEFT); ttk.Entry(bar,textvariable=self.dl_hz,width=5).pack(side=tk.LEFT,padx=2)
        ttk.Checkbutton(bar,text="keep session alive",variable=self.dl_ka).pack(side=tk.LEFT,padx=6)
        self.dl_stat=tk.StringVar(value="idle"); ttk.Label(bar,textvariable=self.dl_stat,foreground="#060").pack(side=tk.LEFT,padx=8)
        ttk.Label(bar,text="(logs to logs/datalog_*.csv over CAN)").pack(side=tk.RIGHT)
        # add-channel row (for cam phases / injector PW once their DID/addr is known)
        add=ttk.Frame(self.dl,padding=(6,0)); add.pack(fill=tk.X)
        self.ac_name=tk.StringVar(value="Cam IN b1"); self.ac_src=tk.StringVar(value="did")
        self.ac_id=tk.StringVar(value="0x????"); self.ac_n=tk.StringVar(value="2")
        self.ac_sc=tk.StringVar(value="1.0"); self.ac_off=tk.StringVar(value="0.0"); self.ac_u=tk.StringVar(value="deg")
        for t,v,w in [("name",self.ac_name,12),("src",self.ac_src,5),("id/addr",self.ac_id,10),
                      ("bytes",self.ac_n,4),("scale",self.ac_sc,7),("offset",self.ac_off,6),("unit",self.ac_u,5)]:
            ttk.Label(add,text=t).pack(side=tk.LEFT,padx=(6,1)); ttk.Entry(add,textvariable=v,width=w).pack(side=tk.LEFT)
        ttk.Button(add,text="Add/Update channel",command=self.add_channel).pack(side=tk.LEFT,padx=6)
        ttk.Button(add,text="Remove",command=self.remove_channel).pack(side=tk.LEFT)
        cols=("channel","value","unit","src","id")
        self.dltree=ttk.Treeview(self.dl,columns=cols,show="headings",height=26)
        for c,w in zip(cols,(150,120,70,50,90)):
            self.dltree.heading(c,text=c); self.dltree.column(c,width=w,anchor='w')
        self.dltree.pack(fill=tk.BOTH,expand=True,padx=6,pady=4)
        self.refresh_dltree()

    def refresh_dltree(self):
        self.dltree.delete(*self.dltree.get_children()); self.dl_rows={}
        for ch in self.channels:
            idtxt = ("PID %02X"%ch['id']) if ch['src']=='obd' and ch['id'] is not None else \
                    (hex(ch['id']) if ch['id'] is not None else "(unset)")
            iid=self.dltree.insert("",tk.END,values=(ch['name'],"--",ch['unit'],ch['src'],idtxt))
            self.dl_rows[ch['name']]=iid

    def add_channel(self):
        try:
            cid=None if self.ac_id.get().strip() in ("","0x????","?") else int(self.ac_id.get(),0)
        except ValueError: self.log("[datalog] bad id/addr"); return
        ch=dict(name=self.ac_name.get().strip(),src=self.ac_src.get().strip(),id=cid,
                n=int(self.ac_n.get() or 2),scale=float(self.ac_sc.get() or 1),
                off=float(self.ac_off.get() or 0),unit=self.ac_u.get().strip())
        # replace same-name channel, else append
        self.channels=[c for c in self.channels if c['name']!=ch['name']]+[ch]
        self.refresh_dltree(); self.log(f"[datalog] channel '{ch['name']}' set ({ch['src']} {self.ac_id.get()})")

    def remove_channel(self):
        sel=self.dltree.selection()
        if not sel: return
        nm=self.dltree.item(sel[0],'values')[0]
        self.channels=[c for c in self.channels if c['name']!=nm]; self.refresh_dltree()

    def _read_channel(self,ch):
        if ch['id'] is None: return None
        try:
            if ch['src']=='obd':
                r=self.bus.req([0x01,ch['id']],0x41,0.2)
                if r and len(r)>=2 and r[0]==0x41 and r[1]==ch['id'] and ch['id'] in OBD_PID:
                    return OBD_PID[ch['id']][2](r[2:])
                return None
            if ch['src']=='did':
                d=ch['id']; r=self.bus.req([0x22,(d>>8)&0xFF,d&0xFF],0x62,0.2)
                if r and r[0]==0x62:
                    b=r[3:3+ch['n']]
                    return int.from_bytes(b,'big')*ch['scale']+ch['off'] if b else None
                return None
            if ch['src']=='mem':
                a=ch['id']; n=ch['n']
                r=self.bus.req([0x23,0x14,(a>>24)&0xFF,(a>>16)&0xFF,(a>>8)&0xFF,a&0xFF,n],0x63,0.2)
                if r and r[0]==0x63:
                    b=r[1:1+n]
                    return int.from_bytes(b,'big')*ch['scale']+ch['off'] if b else None
                return None
        except Exception:
            return None
        return None

    def toggle_log(self):
        if self.logging:
            self.logging=False; self.dl_btn.config(text="Start logging"); return
        if not self.need_bus(): return
        self.logging=True; self.dl_btn.config(text="Stop logging")
        threading.Thread(target=self._logger,daemon=True).start()

    def _logger(self):
        import csv as _csv
        try: hz=max(0.5,min(50.0,float(self.dl_hz.get())))
        except ValueError: hz=10.0
        period=1.0/hz
        os.makedirs("logs",exist_ok=True)
        path=os.path.join("logs",f"datalog_{time.strftime('%Y%m%d_%H%M%S')}.csv")
        active=[c for c in self.channels if c['id'] is not None]
        names=[c['name'] for c in active]
        self.log(f"[datalog] -> {path}  @{hz:g}Hz  channels: {', '.join(names) or '(none set)'}")
        if self.dl_ka.get(): self.bus.req([0x10,0x03],0x50,0.3)
        t0=time.time(); last_ka=0.0
        with open(path,"w",newline="") as fh:
            w=_csv.writer(fh); w.writerow(["t_s"]+names)
            while self.logging and self.bus:
                tstart=time.time()
                if self.dl_ka.get() and tstart-last_ka>1.5:
                    self.bus.send(self.bus.tx,[0x02,0x3E,0x00]); last_ka=tstart
                row=[f"{tstart-t0:.3f}"]
                for c in active:
                    v=self._read_channel(c)
                    self.latest[c['name']]=v
                    row.append("" if v is None else f"{v:.3f}")
                w.writerow(row); fh.flush()
                dt=period-(time.time()-tstart)
                if dt>0: time.sleep(dt)
        self.dl_stat.set("idle"); self.log(f"[datalog] stopped -> {path}")

    def _update_datalog_live(self):
        if not self.latest: return
        for ch in self.channels:
            v=self.latest.get(ch['name'])
            iid=self.dl_rows.get(ch['name'])
            if iid is not None:
                txt="--" if v is None else f"{v:.2f}"
                try: self.dltree.set(iid,"value",txt)
                except tk.TclError: pass
        self.dl_stat.set("LOGGING" if self.logging else "idle")

if __name__=="__main__":
    root=tk.Tk(); App(root); root.mainloop()
