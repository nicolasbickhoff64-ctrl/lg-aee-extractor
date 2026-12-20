import argparse
import os
import re
import struct
import zlib

# =====================================================================
# LG / MEDIATEK AEE SYSTEM KEYS & PASSWORD
# =====================================================================
XOR_KEY = b"\xba\xa7*Qao\x15\x178\xdaMT6573"
ZIP_PWD = b"Z8wQh6o3"

# Standard CRC32 lookup table for ZipCrypto decryption
CRC_TAB = []
for i in range(256):
    c = i
    for _ in range(8):
        c = (0xEDB88320 ^ (c >> 1)) if (c & 1) else (c >> 1)
    CRC_TAB.append(c)


def zipcrypto_dec(data: bytes, pwd: bytes) -> bytes:
    """Decrypts traditional ZipCrypto-protected payloads."""
    k0, k1, k2 = 0x12345678, 0x23456789, 0x34567890
    for b in pwd:
        k0 = CRC_TAB[(k0 ^ b) & 0xFF] ^ (k0 >> 8)
        k1 = ((k1 + (k0 & 0xFF)) * 0x08088405 + 1) & 0xFFFFFFFF
        k2 = CRC_TAB[(k2 ^ (k1 >> 24)) & 0xFF] ^ (k2 >> 8)

    out = bytearray(len(data))
    for i, c in enumerate(data):
        t = (k2 | 2) & 0xFFFF
        v = c ^ (((t * (t ^ 1)) >> 8) & 0xFF)
        k0 = CRC_TAB[(k0 ^ v) & 0xFF] ^ (k0 >> 8)
        k1 = ((k1 + (k0 & 0xFF)) * 0x08088405 + 1) & 0xFFFFFFFF
        k2 = CRC_TAB[(k2 ^ (k1 >> 24)) & 0xFF] ^ (k2 >> 8)
        out[i] = v
    return bytes(out)


def deobfuscate_filename(name: str) -> str:
    """Reverses LG's 3-way string interleaving, delimiters, and string reversal."""
    parts = re.split(r"(SdxSA|SlneO|taZP|dxSA|lneO)", name)
    if len(parts) >= 6:
        p0, p1, p2 = parts[0], parts[2], parts[4]
        res = []
        for i in range(max(len(p0), len(p1), len(p2))):
            if i < len(p0):
                res.append(p0[i])
            if i < len(p1):
                res.append(p1[i])
            if i < len(p2):
                res.append(p2[i])
        name = "".join(res)

    if name.endswith("_Y"):
        name = "SYS_" + name[:-2][::-1]
    else:
        name = name[::-1]

    return name


def process_dbg(input_dbg: str, output_zip: str, output_dir: str, pwd: bytes) -> None:
    if not os.path.exists(input_dbg):
        print(f"[!] File not found: {input_dbg}")
        return

    with open(input_dbg, "rb") as f:
        raw = bytearray(f.read())

    size = len(raw)

    # 1. Apply 16-byte XOR to the first 0x100 (256) bytes if encrypted
    if not raw.startswith(b"PK\x03\x04"):
        for i in range(min(0x100, size)):
            raw[i] ^= XOR_KEY[i & 0xF]

    # 2. Apply 16-byte XOR to the last 0x1000 (4096) bytes (Central Directory / EOCD)
    start_tail = max(0, size - 0x1000)
    if b"PK\x05\x06" not in raw[start_tail:]:
        for i in range(size - start_tail):
            raw[start_tail + i] ^= XOR_KEY[i & 0xF]

    # 3. Save the restored pure ZIP archive
    with open(output_zip, "wb") as zf:
        zf.write(raw)
    print(f"[*] Clean ZIP archive created: '{output_zip}'")

    # 4. Scan Local File Headers (PK\x03\x04), decrypt with ZipCrypto, and extract
    os.makedirs(output_dir, exist_ok=True)
    pos = 0
    count = 0

    while True:
        idx = raw.find(b"PK\x03\x04", pos)
        if idx == -1 or idx + 30 > size:
            break

        ver, flags, comp, mtime, mdate, crc, csize, usize, nlen, elen = struct.unpack(
            "<HHHHHIIIHH", raw[idx + 4 : idx + 30]
        )
        name_raw = raw[idx + 30 : idx + 30 + nlen].decode("utf-8", errors="replace")
        real_name = deobfuscate_filename(name_raw)

        data_start = idx + 30 + nlen + elen
        payload = bytes(raw[data_start : data_start + csize])

        # Decrypt ZipCrypto payload and strip the 12-byte encryption header
        dec = zipcrypto_dec(payload, pwd)[12:] if (flags & 1) else payload

        try:
            plain = zlib.decompress(dec, -15) if comp == 8 else dec
            safe_name = os.path.basename(real_name) or f"file_{count:02d}.txt"
            with open(os.path.join(output_dir, safe_name), "wb") as out_f:
                out_f.write(plain)
            print(f"[+] [{count:02d}] {safe_name:28s} ({len(plain):8d} bytes) -> EXTRACTED!")
            count += 1
        except Exception as e:
            print(f"[-] [{count:02d}] {real_name:28s} -> Failed: {e}")

        pos = data_start + csize

    print(f"\n[SUCCESS] Extracted {count} files into '{output_dir}/'!")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Decrypts and extracts LG/MediaTek AEE .dbg crash logs."
    )
    parser.add_argument(
        "dbg", nargs="?", default="log.dbg", help="Input .dbg file (default: log.dbg)"
    )
    parser.add_argument(
        "-z", "--zip", default="decrypted_aee.zip", help="Output clean .zip filename"
    )
    parser.add_argument(
        "-o", "--out", default="AEE_EXTRACTED", help="Output directory for extracted logs"
    )
    parser.add_argument(
        "-p", "--pwd", default="Z8wQh6o3", help="ZipCrypto password (default: Z8wQh6o3)"
    )

    args = parser.parse_args()
    process_dbg(args.dbg, args.zip, args.out, args.pwd.encode("utf-8"))
