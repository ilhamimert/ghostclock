#!/usr/bin/env python3
import re, sys

def parse(escaped):
    # "\x0d\x12..." -> bytes
    hexes = re.findall(r'\\x([0-9a-fA-F]{2})', escaped)
    return bytes(int(h, 16) for h in hexes)

def dump_common_header(b, label):
    print(f"--- {label} (len={len(b)}) ---")
    print("raw:", b.hex())
    msg_type = b[0] & 0x0F
    major_sdo = b[0] >> 4
    version = b[1] & 0x0F
    minor_version = b[1] >> 4
    msg_len = int.from_bytes(b[2:4], 'big')
    domain = b[4]
    reserved1 = b[5]
    flags = int.from_bytes(b[6:8], 'big')
    correction = int.from_bytes(b[8:16], 'big', signed=True)
    reserved2 = b[16:20].hex()
    src_clock_id = b[20:28].hex()
    src_port = int.from_bytes(b[28:30], 'big')
    seq_id = int.from_bytes(b[30:32], 'big')
    control = b[32]
    log_msg_interval = b[33] if b[33] < 128 else b[33]-256
    print(f"  messageType={msg_type:#x} majorSdoId={major_sdo}")
    print(f"  version={version} minorVersion={minor_version}")
    print(f"  messageLength={msg_len}")
    print(f"  domainNumber={domain} reserved1={reserved1}")
    print(f"  flagField={flags:#06x}")
    print(f"  correctionField={correction}")
    print(f"  reserved2={reserved2}")
    print(f"  sourcePortIdentity.clockIdentity={src_clock_id} .portNumber={src_port}")
    print(f"  sequenceId={seq_id}")
    print(f"  controlField={control} logMessageInterval={log_msg_interval}")
    # management body starts at 34
    body = b[34:]
    print(f"  --- management body (len={len(body)}) ---")
    print("  raw:", body.hex())
    # prefix = targetPortIdentity(10) + startingBoundaryHops(1) + boundaryHops(1)
    #        + actionField(1) + reserved(1) = 14 bytes  (deneysel olarak doğrulandı:
    #        PARENT_DATA_SET'te bu offsetle tlvType=0x0001 çıkıyor, 13 ile 0x0000 çıkıyordu)
    if len(body) >= 14:
        target_clock_id = body[0:8].hex()
        target_port = int.from_bytes(body[8:10], 'big')
        starting_boundary_hops = body[10]
        boundary_hops = body[11]
        action_byte = body[12]
        reserved = body[13]
        print(f"  targetPortIdentity.clockIdentity={target_clock_id} .portNumber={target_port:#06x}")
        print(f"  startingBoundaryHops={starting_boundary_hops} boundaryHops={boundary_hops}")
        print(f"  actionField={action_byte & 0x0F} (0=GET,1=SET,2=RESPONSE,3=COMMAND,4=ACK) reserved={reserved}")
        tlv = body[14:]
        print(f"  --- TLV (len={len(tlv)}) ---  [packet offset {34+14}]")
        print("  raw:", tlv.hex())
        if len(tlv) >= 6:
            tlv_type = int.from_bytes(tlv[0:2], 'big')
            tlv_len = int.from_bytes(tlv[2:4], 'big')
            mgmt_id = int.from_bytes(tlv[4:6], 'big')
            print(f"  tlvType={tlv_type:#06x} lengthField={tlv_len} managementId={mgmt_id:#06x}")
            data = tlv[6:6+tlv_len-2]
            if label.endswith("_REQ"):
                print(f"  istek dataField uzunluğu={len(data)} (lengthField-2={tlv_len-2})")
            print(f"  dataField ({len(data)} bytes) [packet offset {34+14+6}]: {data.hex()}")
    print()

if __name__ == "__main__":
    current = "?"
    with open(sys.argv[1]) as f:
        for line in f:
            line = line.strip()
            m = re.match(r'^=====\s*(\S+)\s*=====$', line)
            if m:
                current = m.group(1)
                continue
            if not line or '\\x' not in line or ':' not in line:
                continue
            label, _, rest = line.partition(':')
            if label not in ("REQ", "RESP"):
                continue
            b = parse(rest)
            dump_common_header(b, f"{current}_{label}")
