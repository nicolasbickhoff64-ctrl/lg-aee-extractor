
import argparse
import os
import re
import struct
import zlib
import zipfile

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
    """Decrypt traditional ZipCrypto-protected data."""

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
    """Reverse LG's filename interleaving, delimiters, and string reversal."""

    parts = re.split(r"(SdxSA|SlneO|taZP|dxSA|lneO)", name)

    if len(parts) >= 6:
        p0, p1, p2 = parts[0], parts[2], parts[4]
        result = []

        for i in range(max(len(p0), len(p1), len(p2))):
            if i < len(p0):
                result.append(p0[i])
            if i < len(p1):
                result.append(p1[i])
            if i < len(p2):
                result.append(p2[i])

        name = "".join(result)

    if name.endswith("_Y"):
        name = "SYS_" + name[:-2][::-1]
    else:
        name = name[::-1]

    return name


def rebuild_zip(source_dir: str, output_zip: str) -> None:
    """Create a new ZIP archive from the extracted files."""

    print("\n[*] Rebuilding ZIP archive...")

    file_count = 0

    with zipfile.ZipFile(
        output_zip,
        "w",
        compression=zipfile.ZIP_DEFLATED
    ) as archive:

        for root, dirs, files in os.walk(source_dir):
            for filename in files:
                file_path = os.path.join(root, filename)

                archive_name = os.path.relpath(file_path, source_dir)

                archive.write(file_path, archive_name)
                file_count += 1

    print(f"[+] Rebuilt ZIP archive: '{output_zip}'")
    print(f"[+] Files added: {file_count}")


def process_dbg(
    input_dbg: str,
    output_zip: str,
    output_dir: str,
    recovered_zip: str,
    pwd: bytes
) -> None:

    if not os.path.exists(input_dbg):
        print(f"[!] File not found: {input_dbg}")
        return

    with open(input_dbg, "rb") as f:
        raw = bytearray(f.read())

    size = len(raw)

    # 1. Restore the first 256 bytes using XOR if necessary
    if not raw.startswith(b"PK\x03\x04"):
        for i in range(min(0x100, size)):
            raw[i] ^= XOR_KEY[i & 0xF]

    # 2. Restore the final 4096 bytes if the EOCD signature is missing
    start_tail = max(0, size - 0x1000)

    if b"PK\x05\x06" not in raw[start_tail:]:
        for i in range(size - start_tail):
            raw[start_tail + i] ^= XOR_KEY[i & 0xF]

    # 3. Save the restored ZIP archive
    with open(output_zip, "wb") as zf:
        zf.write(raw)

    print(f"[*] Clean ZIP archive created: '{output_zip}'")

    # 4. Extract files from local ZIP headers
    os.makedirs(output_dir, exist_ok=True)

    pos = 0
    count = 0

    while True:
        idx = raw.find(b"PK\x03\x04", pos)

        if idx == -1 or idx + 30 > size:
            break

        try:
            (
                ver, flags, comp, mtime, mdate,
                crc, csize, usize, nlen, elen
            ) = struct.unpack(
                "<HHHHHIIIHH",
                raw[idx + 4:idx + 30]
            )

            name_start = idx + 30
            name_end = name_start + nlen

            name_raw = raw[name_start:name_end].decode(
                "utf-8",
                errors="replace"
            )

            real_name = deobfuscate_filename(name_raw)

            data_start = name_end + elen
            data_end = data_start + csize

            if data_end > size:
                print(f"[-] Invalid data boundary: {real_name}")
                break

            payload = bytes(raw[data_start:data_end])

            # Decrypt ZipCrypto data and remove its 12-byte header
            if flags & 1:
                dec = zipcrypto_dec(payload, pwd)

                if len(dec) < 12:
                    raise ValueError("Invalid ZipCrypto payload")

                dec = dec[12:]
            else:
                dec = payload

            # Decompress raw DEFLATE data when necessary
            if comp == 8:
                plain = zlib.decompress(dec, -15)
            elif comp == 0:
                plain = dec
            else:
                raise ValueError(f"Unsupported compression method: {comp}")

            # Prevent directory traversal and use a safe filename
            safe_name = os.path.basename(real_name)

            if not safe_name:
                safe_name = f"file_{count:02d}.bin"

            output_path = os.path.join(output_dir, safe_name)

            with open(output_path, "wb") as out_f:
                out_f.write(plain)

            print(
                f"[+] [{count:02d}] {safe_name:28s} "
                f"({len(plain):8d} bytes) -> EXTRACTED!"
            )

            count += 1

            pos = data_end

        except Exception as e:
            print(f"[-] Extraction error at offset 0x{idx:X}: {e}")
            pos = idx + 4

    print(f"\n[SUCCESS] Extracted {count} files into '{output_dir}/'!")

    # 5. Rebuild a new ZIP using the extracted and renamed files
    if count > 0:
        rebuild_zip(output_dir, recovered_zip)
    else:
        print("[!] No files were extracted. ZIP reconstruction skipped.")


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Decrypts, extracts, and rebuilds LG/MediaTek AEE .dbg crash logs."
    )

    parser.add_argument(
        "dbg",
        nargs="?",
        default="log.dbg",
        help="Input .dbg file (default: log.dbg)"
    )

    parser.add_argument(
        "-z",
        "--zip",
        default="decrypted_aee.zip",
        help="Output ZIP after XOR restoration"
    )

    parser.add_argument(
        "-o",
        "--out",
        default="AEE_EXTRACTED",
        help="Output directory for extracted files"
    )

    parser.add_argument(
        "-r",
        "--recovered-zip",
        default="recovered_aee.zip",
        help="Output rebuilt ZIP archive"
    )

    parser.add_argument(
        "-p",
        "--pwd",
        default=ZIP_PWD.decode("utf-8"),
        help="ZipCrypto password"
    )

    args = parser.parse_args()

    process_dbg(
        args.dbg,
        args.zip,
        args.out,
        args.recovered_zip,
        args.pwd.encode("utf-8")
    )
