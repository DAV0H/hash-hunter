# hash-hunter

Find known-bad files by their hash, and catch unexpected changes to important folders. It's a mini antivirus signature scanner and a mini [Tripwire](https://en.wikipedia.org/wiki/Open_Source_Tripwire) in one Python script.

## Commands

| Command | What it does |
|---------|--------------|
| `scan` | Hashes every file in a folder and matches it against a known-bad list |
| `baseline` | Saves a snapshot of each file's SHA-256, size and permissions |
| `check` | Compares a folder to its baseline and reports **added**, **removed**, **modified** and **permission-changed** files |
| `hash` | Prints the MD5, SHA-1 and SHA-256 of one file, plus a VirusTotal link |

`scan` and `check` exit with code **1** when they find something. That makes them easy to use in cron jobs or scripts that send alerts.

## Usage

```bash
# Hunt for known malware in your Downloads folder
python3 hash_hunter.py scan ~/Downloads --bad bad_hashes.txt

# File integrity monitoring: snapshot /etc, then check it later
sudo python3 hash_hunter.py baseline /etc -o etc_baseline.json
sudo python3 hash_hunter.py check /etc --baseline etc_baseline.json

# Hash a single file to look up on VirusTotal
python3 hash_hunter.py hash suspicious.bin
```

Options for `scan`, `baseline` and `check`:

| Option | Default | Meaning |
|--------|---------|---------|
| `--max-mb N` | 200 | Skip files larger than N MB |
| `--exclude ...` | `.git __pycache__ node_modules` | Folder or file names to skip |
| `--json FILE` | | Save results as JSON |

Standard library only, Python 3.8+. Files are read in 1 MB chunks, so large files don't fill up memory.

## Known-bad hash lists

Two formats work:

**Plain text:** one hash per line, with an optional label after it. MD5, SHA-1 and SHA-256 are detected automatically.
```
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f  EICAR-Test-File
```

**MalwareBazaar CSV export:** download recent samples from [bazaar.abuse.ch/export](https://bazaar.abuse.ch/export/) and pass the CSV directly. The malware family from the `signature` column becomes the label, so a hit shows up as something like `AgentTesla`.

## Try it

```bash
python3 hash_hunter.py scan samples/demo_folder --bad samples/bad_hashes.txt
```
```
Loaded 3 known-bad hashes from samples/bad_hashes.txt
Scanned 3 files (0 unreadable)

[!] 1 MATCH(ES) FOUND:
  samples/demo_folder/invoice.pdf.exe
     sha256=35e55b4fa2cc...  (Demo.FakeDropper)
```

Here's what an integrity check looks like after someone tampers with a folder:
```
ADDED (1):
  + backdoor.sh
REMOVED (1):
  - docs/notes.txt
MODIFIED (1):
  ~ readme.txt
PERMISSIONS CHANGED (1):
  ! invoice.pdf.exe  0o644 -> 0o777

Result: CHANGES DETECTED
```

All the sample files are harmless text. The "malware" is a plain text file whose hash was added to the demo list. The list also includes the hashes of the harmless [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/).

## Run it on a schedule

Here's a cron entry that checks `/etc` every night and logs any changes:
```cron
0 3 * * * python3 /opt/hash-hunter/hash_hunter.py check /etc --baseline /root/etc_baseline.json >> /var/log/hash-hunter.log 2>&1
```

## Limitations

- Hash matching only catches **exact** copies of known files. Changing a single byte gives a new hash, which is why real AV tools also use behavior detection and YARA rules.
- Store your baseline somewhere an attacker can't edit it, like read-only media or another machine.

## Roadmap

- [ ] YARA rule scanning (`yara-python`)
- [ ] Opt-in VirusTotal API lookups for unknown hashes
- [ ] Fuzzy hashing with ssdeep or TLSH to catch near-duplicates
- [ ] Watch mode with real-time alerts using inotify
