# LG MediaTek AEE `.dbg` Decryptor & Extractor

A Python tool to decrypt, extract, and rebuild LG MediaTek AEE crash dump files (`.dbg`).

**Reverse-engineered from LG's MediaTek AEE implementation.**

[![Python](https://img.shields.io/badge/Python-3.6%2B-blue)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-None-success)]()
[![Platform](https://img.shields.io/badge/Platform-LG%20MediaTek-orange)]()
[![Tested](https://img.shields.io/badge/Tested-LG%20K8%2B-brightgreen)]()

---

## Overview

LG MediaTek AEE crash dumps use multiple layers of obfuscation and protection, making their contents difficult to inspect with standard ZIP utilities.

This tool reverses the relevant transformations, extracts the internal diagnostic files, restores their filenames, and creates a new, usable ZIP archive.

The project was developed through reverse engineering of LG's customized `libaed.so` implementation and testing against an actual LG K8+ crash dump.

## How Does It Work?

The extraction process consists of several stages:

1. **XOR Restoration:** Restores the obfuscated ZIP header and trailer regions.
2. **Filename Deobfuscation:** Reverses LG's filename transformation, including string interleaving and reversal.
3. **ZipCrypto Decryption:** Decrypts protected file contents using the configured password.
4. **Decompression:** Decompresses raw DEFLATE streams when necessary.
5. **File Extraction:** Writes the recovered diagnostic files to the output directory.
6. **ZIP Reconstruction:** Creates a new ZIP archive containing the extracted files with their restored filenames.

## Features

- Restores obfuscated ZIP regions.
- Reverses LG's filename obfuscation.
- Supports traditional ZipCrypto decryption.
- Supports raw DEFLATE decompression and uncompressed entries.
- Extracts individual AEE diagnostic files.
- Rebuilds a new ZIP archive from the extracted files.
- Supports custom passwords.
- Uses Python standard-library modules only.

## Requirements

- Python 3.6 or newer.
- No third-party dependencies.

## Installation

Clone the repository:

```bash
git clone https://github.com/nicolasbickhoff64-ctrl/lg-aee-extractor.git
cd lg-aee-extractor
```

## Usage

Basic extraction:

```bash
python lg_aee_extractor.py log.dbg
```

Custom output directory:

```bash
python lg_aee_extractor.py log.dbg -o logs
```

Specify all output files:

```bash
python lg_aee_extractor.py log.dbg -o logs -z clean.zip -r recovered.zip
```

Use a custom ZipCrypto password:

```bash
python lg_aee_extractor.py log.dbg -p YOUR_PASSWORD
```

### Command-line Arguments

| Argument | Description | Default |
|---|---|---|
| `dbg` | Input `.dbg` file | `log.dbg` |
| `-z`, `--zip` | ZIP after XOR restoration | `decrypted_aee.zip` |
| `-o`, `--out` | Directory for extracted files | `AEE_EXTRACTED` |
| `-r`, `--recovered-zip` | Reconstructed ZIP archive | `recovered_aee.zip` |
| `-p`, `--pwd` | ZipCrypto password | `Z8wQh6o3` |

## Output Files

The tool generates three main outputs:

| Output | Description |
|---|---|
| `decrypted_aee.zip` | Original ZIP data after XOR restoration |
| `AEE_EXTRACTED/` | Extracted files with deobfuscated filenames |
| `recovered_aee.zip` | Newly reconstructed ZIP containing the extracted files |

**Important:** `recovered_aee.zip` is a newly generated archive. It is not a byte-for-byte reconstruction of the original LG archive. Its entries contain the recovered, decrypted, and decompressed files.

## Extracted AEE Files

Depending on the dump, recovered files may include:

- `__exp_main.txt`
- `SYS_RAMCONSOLE_RAW`
- `SYS_PSTORE_RAW`
- `KEDUMP_CRC`
- `SYS_LAST_DRAM`
- `SYS_LAST_CPU_BUS`
- `SYS_LAST_SPM_DATA`
- `SYS_ATF_LAST`
- `SYS_CPUHVFS_RAW`
- `SYS_MCDI_DATA`
- `ZAEE_LOG`
- `SYS_EXP_PL_LK`
- `SYS_LAST_KMSG`
- `SYS_REBOOT_REASON`
- `SYS_VERSION_INFO`
- `INTERRUPT_NUM_NAME_MAPS`
- `SYS_CHIP_INFO`
- `SYS_VCORE_DEBUG`
- `SYS_OPP_TABLE`
- `SYS_ANRDOID_LOG_ALL`
- `ZZ_INTERNAL`

The exact contents depend on the crash dump.

## Password Information

The current implementation uses the default ZipCrypto password:

```text
Z8wQh6o3
```

A custom password can be supplied using `-p` or `--pwd`.

Reverse engineering also identified LG password-generation logic involving `err_code` and `ae_db_xx_secret`. However, dynamic password generation is not implemented in the current version.

## Test Results

**Tested successfully on an LG K8+ (LM-X120BMW) running its stock Android 9 firmware.**

Example output:

```text
[*] Clean ZIP archive created: 'clean.zip'
[+] [00] __exp_main.txt              -> EXTRACTED!
[+] [01] SYS_RAMCONSOLE_RAW          -> EXTRACTED!
[+] [02] SYS_PSTORE_RAW              -> EXTRACTED!
...
[SUCCESS] Extracted 21 files into 'logs/'!

[*] Rebuilding ZIP archive...
[+] Rebuilt ZIP archive: 'recovered.zip'
[+] Files added: 21
```

This confirms successful extraction from the tested dump. Other devices and firmware versions have not yet been verified.

## Demo

<img width="691" height="570" alt="image" src="https://github.com/user-attachments/assets/e71fc102-9c04-4144-af16-fda1a715346b" />


## Compatibility

| Device | Status |
|---|---|
| LG K8+ (LM-X120BMW) | Tested successfully |
| Other LG MediaTek devices | Not tested |

Testing reports from other devices are welcome!

## Technical Limitations

- The current implementation scans ZIP local file headers directly.
- ZIP64 archives are not supported.
- The extractor does not currently perform complete CRC32 validation.
- Some unsupported compression methods may fail.
- Dynamic password generation based on `err_code` is not implemented.
- Successful extraction on one device does not guarantee compatibility with other LG devices.

## Contributing

If you own an LG MediaTek device and have an AEE `.dbg` dump, you can help test compatibility.

Contributions, bug reports, and additional test results are welcome.

Please do not upload raw crash dumps publicly without checking them for personal information, device identifiers, and sensitive diagnostic data.

## Credits

- **Nicolas Bickhoff:** Reverse engineering, Ghidra investigation, implementation, testing, and project development.
- **Google Gemini:** AI-assisted code development and technical analysis.

## License

See the [`LICENSE`](LICENSE) file for license information.

---

**LG Mobile may be gone, but its crash logs are still being reverse-engineered.**
