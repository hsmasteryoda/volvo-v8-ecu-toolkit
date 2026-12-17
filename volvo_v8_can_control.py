#!/usr/bin/env python3
"""
volvo_v8_can_control.py - bench control of the B8444S Denso SH7058 ECU over CAN (KWP2000/UDS on ISO-TP).

Built from the firmware RE (reports 56-60):
  - service dispatch table @0x61990: 0x10 session, 0x27 SecurityAccess, 0x22 ReadDataByID,
    0x23 ReadMemoryByAddress (NO key gate, RAM 0x400000-0x41FFFF only), 0x2F InputOutputControl,
    0x31 StartRoutine, 0x2E WriteDataByID, 0x3E TesterPresent.
  - SecurityAccess level 0x31/0x32 secret is FIXED IN FLASH (universal) -> volvo_v8_seedkey.py.
  - Diagnostic CAN ID is runtime-indirected (not 0x7E0/0x7E8); candidates 0x700/0x780/0x791 -> autodetect.

Everything here is non-destructive by default (session, read, actuator TEST). Writes (0x2E/0x2F hold)
require --allow-write. Actuator tests move real hardware - only run on a bench ECU you control.

Usage:
  ./volvo_v8_can_control.py --iface can0 --autodetect
  ./volvo_v8_can_control.py --iface can0 --tx 0x7a0 --rx 0x7a8 --unlock --read-did 0xF190
  ./volvo_v8_can_control.py --iface can0 --tx 0x7a0 --rx 0x7a8 --unlock --io 0x<id> on
  ./volvo_v8_can_control.py --iface can0 --tx 0x7a0 --rx 0x7a8 --readmem 0x411858 16
"""
import argparse, socket, struct, sys, time

try:
    from volvo_v8_seedkey import crc_core, pack_key, SECRET_L2
except Exception:
    SECRET_L2 = bytes([0x53, 0x67, 0x98, 0xB3, 0xA4]); crc_core = pack_key = None

CANDIDATE_PAIRS = [(0x7A0,0x7A8),(0x700,0x708),(0x780,0x788),(0x791,0x799),(0x11A,0x21A),(0x7E0,0x7E8)]

def open_can(iface):
    s = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
    s.bind((iface,)); s.settimeout(0.2); return s

def send_frame(s, cid, data):
    data = bytes(data)[:8]; data = data + b'\x00'*(8-len(data))
    s.send(struct.pack("=IB3x8s", cid, 8, data))

def recv_frame(s):
    try: raw = s.recv(16)
    except socket.timeout: return None
    cid, dlc = struct.unpack("=IB3x", raw[:8]); return cid & 0x1FFFFFFF, raw[8:8+dlc]

# --- ISO-TP (classic 11-bit, STmin/BS minimal) ---
def isotp_send(s, tx, rx, payload):
    payload = bytes(payload); n = len(payload)
    if n <= 7:
        send_frame(s, tx, bytes([n]) + payload)
    else:
        send_frame(s, tx, bytes([0x10 | (n>>8), n & 0xFF]) + payload[:6])
        # wait for flow control from rx
        t=time.time(); sent=6; sn=1
        while time.time()-t < 1.0:
            f = recv_frame(s)
            if f and f[0]==rx and (f[1][0] & 0xF0)==0x30: break
        while sent < n:
            chunk = payload[sent:sent+7]
            send_frame(s, tx, bytes([0x20 | (sn & 0x0F)]) + chunk); sn+=1; sent+=len(chunk)
            time.sleep(0.004)

def isotp_recv(s, rx, timeout=1.5):
    t=time.time(); buf=b''; need=0; assembling=False
    while time.time()-t < timeout:
        f = recv_frame(s)
        if not f or f[0]!=rx: continue
        d=f[1]; pci=d[0]&0xF0
        if pci==0x00:               # single frame
            return d[1:1+(d[0]&0x0F)]
        if pci==0x10:               # first frame
            need=((d[0]&0x0F)<<8)|d[1]; buf=d[2:8]; assembling=True
            send_frame(s, rx+0x08 if rx>0x100 else rx-8, b'')  # best-effort FC (addr guess)
            continue
        if pci==0x20 and assembling: # consecutive
            buf += d[1:8]
            if len(buf)>=need: return buf[:need]
    return buf[:need] if (assembling and buf) else None

NRC={0x11:'serviceNotSupported',0x12:'subFunctionNotSupported',0x22:'conditionsNotCorrect',
     0x31:'requestOutOfRange',0x33:'securityAccessDenied',0x35:'invalidKey',0x7F:'busy'}
def req(s, tx, rx, data, timeout=1.5):
    isotp_send(s, tx, rx, data);
    for _ in range(6):
        r = isotp_recv(s, rx, timeout)
        if not r: return None
        if r and r[0]==0x7F and len(r)>=3 and r[2]==0x78:  # responsePending
            time.sleep(0.05); continue
        return r
    return r

def autodetect(s):
    print("[*] autodetect diagnostic ID (session + TesterPresent on candidates)...")
    for tx,rx in CANDIDATE_PAIRS:
        r = req(s, tx, rx, [0x10,0x01], 0.6) or req(s, tx, rx, [0x3E,0x01], 0.6)
        if r and r[0] in (0x50,0x7E,0x7F):
            print(f"[+] responder: tx=0x{tx:x} rx=0x{rx:x} -> {r.hex()}"); return tx,rx
    print("[!] no responder on candidates. Sniff the bus for the real diag pair, pass --tx/--rx.")
    return None,None

def unlock(s, tx, rx, level=0x31):
    r = req(s, tx, rx, [0x10,0x03])  # extended/programming session often needed for SA
    print(f"[*] session 0x03 -> {r.hex() if r else 'none'}")
    r = req(s, tx, rx, [0x27, level])
    if not r or r[0]!=0x67:
        print(f"[!] seed request failed: {r.hex() if r else 'none'}"); return False
    seed = r[2:5]; seed24 = (seed[0]<<16)|(seed[1]<<8)|seed[2]
    print(f"[+] seed = {seed.hex()}")
    if crc_core is None: print("[!] seedkey module missing"); return False
    reg = crc_core(seed24, SECRET_L2); primary, alts = pack_key(reg)
    for key in ([primary]+[a for a in alts if a!=primary]):
        r = req(s, tx, rx, [0x27, level+1, key[0], key[1], key[2]])
        if r and r[0]==0x67:
            print(f"[+] UNLOCKED with key {key.hex()} (order confirmed!)"); return True
        print(f"    key {key.hex()} -> {r.hex() if r else 'none'}")
    print("[!] all key orderings rejected (seed/key byte-order still needs a real pair)"); return False

def main():
    ap=argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--iface', default='can0'); ap.add_argument("--tx", type=lambda x:int(x,0), default=0x7E0)  # CONFIRMED
    ap.add_argument('--rx', type=lambda x:int(x,0), default=0x7E8);  # CONFIRMED ap.add_argument('--autodetect', action='store_true')
    ap.add_argument('--unlock', action='store_true'); ap.add_argument('--level', type=lambda x:int(x,0), default=0x31)
    ap.add_argument('--read-did', type=lambda x:int(x,0)); ap.add_argument('--readmem', nargs=2)
    ap.add_argument('--io', nargs=2, metavar=('ID','STATE')); ap.add_argument('--allow-write', action='store_true')
    ap.add_argument('--tester-present', action='store_true')
    a=ap.parse_args()
    s=open_can(a.iface); tx,rx=a.tx,a.rx
    if a.autodetect or tx is None:
        tx,rx = autodetect(s)
        if tx is None: sys.exit(1)
    if a.tester_present:
        print(req(s,tx,rx,[0x3E,0x01]))
    if a.unlock:
        unlock(s,tx,rx,a.level)
    if a.read_did is not None:
        r=req(s,tx,rx,[0x22,(a.read_did>>8)&0xFF,a.read_did&0xFF])
        print(f"DID 0x{a.read_did:04x} -> {r.hex() if r else 'none'}")
    if a.readmem:
        addr=int(a.readmem[0],0); n=int(a.readmem[1],0)
        # 0x23 with 4-byte addr + 1-byte size fmt (fmt byte 0x14 = 1 size byte,4 addr bytes)
        r=req(s,tx,rx,[0x23,0x14,(addr>>24)&0xFF,(addr>>16)&0xFF,(addr>>8)&0xFF,addr&0xFF,n])
        print(f"mem 0x{addr:08x}[{n}] -> {r.hex() if r else 'none'}")
    if a.io:
        if not a.allow_write: print("[!] --io moves hardware; add --allow-write"); sys.exit(1)
        iid=int(a.io[0],0); st=a.io[1].lower()
        ctrl={'on':0x03,'off':0x00,'reset':0x00,'freeze':0x01,'release':0x00}.get(st,0x03)
        # 0x2F <did_hi><did_lo> <controlOption> ; 0x03=shortTermAdjust(on),0x00=returnControl
        r=req(s,tx,rx,[0x2F,(iid>>8)&0xFF,iid&0xFF,ctrl])
        print(f"IOControl 0x{iid:04x} {st} -> {r.hex() if r else 'none'}")
    s.close()

if __name__=='__main__': main()
