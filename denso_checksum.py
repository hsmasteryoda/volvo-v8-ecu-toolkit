#!/usr/bin/env python3
"""
denso_checksum.py - Denso SH7058 (B8444S / B32V8) flash block-checksum library + NM sleep patcher.
==================================================================================================
Checksum algorithm (recovered from the reference bin, report 63):
  A table of 16-byte... no: 12-byte records at flash 0xFFB80, each {u32 start, u32 end, u32 stored}.
  For every block:  (sum_of_BE32_words(start..end inclusive) + stored) & 0xFFFFFFFF == 0x5AA5A55A
  i.e.  stored = (0x5AA5A55A - sum32_words(start,end)) & 0xFFFFFFFF
  The magic 0x5AA5A55A is also written as the table terminator record. The checksum table itself and
  the stored words sit at 0xFFB80+ , outside every summed block, so recompute is self-consistent.

Use:
  denso_checksum.py verify  <bin>                 # check all block checksums
  denso_checksum.py fix     <in.bin> <out.bin>    # recompute+write all checksums (after any edit)
  denso_checksum.py nosleep <in.bin> <out.bin> [--value 0xFFFF]
        # patch the NM sleep timeout @0x49F14 (default 3750 -> 0xFFFF = never sleeps on the bench),
        # then recompute checksums. Result must be written to the ECU in BOOT MODE (not over CAN).
  denso_checksum.py o2suppress <in.bin> <out.bin>
        # zero the O2/catalyst DTC codes in the master table (report 85/88) so the DTC REPORTER
        # (FUN_0001e000 skips code==0) never lists them -> clean scan-tool dash on a 1-sensor / no-cat
        # build. Then recompute checksums. BOOT-MODE write only.
        # CAVEAT: suppresses REPORTING; MIL-lamp logic is separate and NOT verified to go dark.
        # NOT required to avoid limp -- missing O2 does not limp this ECU (report 88). Cosmetic.
"""
import sys, struct

MAGIC   = 0x5AA5A55A
TBL     = 0xFFB80          # checksum descriptor table
NREC    = 16
SLEEP_TIMEOUT_ADDR = 0x49F14   # NM state-4 up-counter threshold (u16, stock 3750 = ~10 s)
# O2 + catalyst DTC code entries in the master table (addr -> 2-byte P-code), report 88.
O2CAT_DTC_ADDRS = [0x443F4,0x443F6,0x443F8,0x443FA,0x443FC,0x443FE,0x44400,0x44402,0x44404,0x44406,
    0x44408,0x4440A,0x4440C,0x4440E,0x44410,0x44412,0x4441C,0x4441E,0x44420,0x44422,0x44424,0x44426,
    0x44428,0x4442A,0x4442C,0x4442E,0x4443A,0x4443C]

def be32(b,o): return struct.unpack('>I', b[o:o+4])[0]
def wr32(ba,o,v): ba[o:o+4] = struct.pack('>I', v & 0xFFFFFFFF)

def records(buf):
    out=[]
    for i in range(NREC):
        o=TBL+i*0xC; a=be32(buf,o); e=be32(buf,o+4); v=be32(buf,o+8)
        out.append((i,o,a,e,v))
    return out

def sum32_words(buf,a,e):
    s=0
    for o in range(a, e+1, 4): s=(s+be32(buf,o))&0xFFFFFFFF
    return s

def verify(buf):
    ok=True
    for i,o,a,e,v in records(buf):
        if a==0 and e==0:  # terminator / unused
            print(f"  rec{i:2}: terminator/unused stored={v:08X}"); continue
        tot=(sum32_words(buf,a,e)+v)&0xFFFFFFFF
        good=(tot==MAGIC)
        ok&=good
        print(f"  rec{i:2}: 0x{a:06X}-0x{e:06X} stored={v:08X} sum+stored={tot:08X} {'OK' if good else 'BAD'}")
    return ok

def fix(buf):
    ba=bytearray(buf); n=0
    for i,o,a,e,v in records(buf):
        if a==0 and e==0: continue
        want=(MAGIC - sum32_words(ba,a,e))&0xFFFFFFFF
        if want!=v: wr32(ba,o+8,want); n+=1; print(f"  rec{i}: {v:08X} -> {want:08X}")
    print(f"[=] corrected {n} block checksum(s)")
    return bytes(ba)

def main():
    if len(sys.argv)<3: print(__doc__); return
    cmd=sys.argv[1]; buf=open(sys.argv[2],'rb').read()
    if cmd=="verify":
        print("[*] verifying block checksums:"); print("[=] ALL OK" if verify(buf) else "[!] MISMATCH")
    elif cmd=="fix":
        out=fix(buf); open(sys.argv[3],'wb').write(out); print(f"[=] wrote {sys.argv[3]}")
    elif cmd=="nosleep":
        val=0xFFFF
        if "--value" in sys.argv: val=int(sys.argv[sys.argv.index("--value")+1],0)
        ba=bytearray(buf); old=struct.unpack('>H',buf[SLEEP_TIMEOUT_ADDR:SLEEP_TIMEOUT_ADDR+2])[0]
        ba[SLEEP_TIMEOUT_ADDR:SLEEP_TIMEOUT_ADDR+2]=struct.pack('>H',val&0xFFFF)
        print(f"[+] NM sleep timeout @0x{SLEEP_TIMEOUT_ADDR:05X}: {old} -> {val} (0x{val:04X})")
        out=fix(ba); open(sys.argv[3],'wb').write(out)
        print(f"[=] wrote {sys.argv[3]}")
        print("[!] WRITE IN BOOT MODE ONLY (flash R/W is not available over running-app CAN).")
        print("[!] Validate on bench: ECM should now broadcast well past 10 s.")
    elif cmd=="o2suppress":
        ba=bytearray(buf); n=0
        for a in O2CAT_DTC_ADDRS:
            code=struct.unpack('>H',buf[a:a+2])[0]
            if code!=0:
                ba[a:a+2]=b'\x00\x00'; n+=1
                print(f"  @0x{a:05X}: P{code:04X} -> 0000")
        print(f"[+] zeroed {n} O2/catalyst DTC code(s)")
        out=fix(ba); open(sys.argv[3],'wb').write(out)
        print(f"[=] wrote {sys.argv[3]}")
        print("[!] WRITE IN BOOT MODE ONLY. Suppresses DTC REPORTING; MIL lamp logic separate (unverified).")
        print("[!] Not needed to avoid limp (missing O2 does not limp this ECU, report 88).")
    else: print(__doc__)

if __name__=="__main__": main()
