# AmpliFilter Usage Guide

## Preliminary Scan
To ensure optimised performance, it is recommended to use Zmap to perform a preliminary scan to filter out target hosts with the target UDP service running first in your envionment, then use AmpliFilter to further detect ones that can be exploited as working DRDoS amplifiers.

It is recommended to pair Zmap with probes in the [UDP Scanning Probe Templates](https://github.com/xyzzklk/udp_scanning_probe_templates) repo.

### Selecting a Probe
Make sure you have Zmap installed on your machine. Choose a probe from the repository for the service you are scanning for. For example, we are scanning DNS servers, so we will pick the [`dns_53.pkt`](https://github.com/xyzzklk/udp_scanning_probe_templates/blob/main/probe_templates/dns_53.pkt) probe.

### Initiating a Scan with Zmap
After probe selection, configure Zmap properly to scan your target environment for up hosts of the target service. Using scanning for DNS servers on the entire WAN as an example, the configuration could be as the following, as shown in the [corresponding pre-built example](https://github.com/xyzzklk/udp_scanning_probe_templates/blob/main/example_scan_dns_entire_wan.sh) in the [UDP Scanning Probe Templates](https://github.com/xyzzklk/udp_scanning_probe_templates) repository.
```shell
sudo zmap \
    -M udp -p 53 \
    --probe-args=file:"./probe_templates/dns_53.pkt" \
    -o dns_up_wan_hosts.txt
```

Zmap's default output format (to `dns_up_wan_hosts.txt`, in this example) would be something like
```txt
192.168.0.1
192.168.0.2
```

One IP each line. AmpliFilter is designed to pick up this text-file format automatically.

Simply wait until Zmap finishes its job.

## Detailed Usage
### Install
The current latest version, 1.1 is compatible with Python 3.14.

#### Option 1: Cloning the Repo
Clone the entire repository
```shell
git clone "https://github.com/xyzzklk/amplifilter.git"
```

Enter the repository's working folder, and install dependencies.
```shell
cd amplifilter
python -m pip install -r requirements.txt
```

Confirm that the script can execute normally by displaying its help menu.
```shell
python amplifilter.py -h
```

#### Option 2: Choosing a Pre-Compiled Release
Go to the [Releases](https://github.com/xyzzklk/amplifilter/releases) page to select the latest version of release compatible with your OS.

Download and extract the archive, then use the following command to test if the binary runs.

Windows:
```powrshell
./amplifilter.exe -h
```

Linux:
```shell
./amplifilter -h
```

#### Option 3: Compiling Yourself
You could use Nuitka or PyInstaller to compile the main script yourself to produce an environment-independent single binary executable of the tool.

Nuitka is generally recommended over PyInstaller for size efficiency and anti-reverse engineering in a red team scenario.

To compile with Nuitka on Windows 11 (assuming already in venv), use
```powershell
pip install nuitka
python -m nuitka --onefile --assume-yes-for-downloads `
  --output-filename=amplifilter.exe `
  --company-name="xyzzklk" `
  --product-name="AmpliFilter" `
  --file-description="A light-weight scanner for detecting UDP services vulnerable to becoming reflectors of amplification DDoS attacks." `
  --file-version=1.1.0.0 `
  --product-version=1.1.0.0 `
  --copyright="Copyright (c) 2026 xyzzklk" `
  amplifilter.py
```

To run:
```powershell
./amplifilter.exe --help
```

To compile with Nuitka on Kali Linux (with newly created venv), run
```shell
sudo apt update
sudo apt install -y build-essential python3-dev python3-venv patchelf ccache
python -m venv .afenv
source .afenv/bin/activate
pip install -r requirements.txt
pip install nuitka
python3 -m nuitka --onefile --assume-yes-for-downloads --output-filename=amplifilter amplifilter.py
```

To run:
```shell
chmod +x amplifilter
./amplifilter --help
```

To distribute it, on Windows:
```powershell
New-Item -ItemType Directory -Force -Path dist\amplifilter-v1.1.0-windows-x64 | Out-Null
Copy-Item amplifilter.exe, README.md, LICENSE.md, CHANGELOG.md dist\amplifilter-v1.1.0-windows-x64\
# Remember to add 7z to PATH
7z a -t7z -mx=9 "amplifilter-v1.1.0-windows-x64.7z" "dist\*"
```

On Kali Linux:
```shell
mkdir -p dist/amplifilter-v1.1.0-linux-amd64
cp amplifilter README.md LICENSE.md CHANGELOG.md dist/amplifilter-v1.1.0-linux-amd64/
tar -czvf amplifilter-v1.1.0-linux-amd64.tar.gz -C dist amplifilter-v1.1.0-linux-amd64
```

### Command-line Syntax
The main executable is run from command line with arguments.
| Option | Description |
| --- | --- |
| -h, --help | Display the built-in help message |
| -i, --input-file INPUT_FILE | Specifies the file containing a list of target host IP addresses to scan. |
| -o, --output-file OUTPUT_FILE | Specifies the file name to write scan results and output to. |
| -p, --protocol | Specifies the target protocol to use when scanning the target hosts. Currently, the tool will automatically use the default port of the protocol, and port is unchangeable without modifying source code. |
| -b, --response-size-threshold RESPONSE_SIZE_THRESHOLD | Threshold of response size in bytes. Any hosts replying with a response under this size will be discarded as it is useless for amplification. Defaults to be equal to the request payload size if not set. (default: None) |
| -t, --timeout TIMEOUT | Maximum time in seconds to wait before a host responds. If host does not respond, it will be considered as unreachable. |
| -s, --output-syntax OUTPUT_SYNTAX | Formatting syntax for output written to file. Variables: [ip], [bytes], where [ip] is IP of host and [bytes] is the recorded response size, like: "[ip] [bytes]", "[ip], [bytes]", "[ip]" (default: [ip]) |
| -v, --log-level {DEBUG,INFO,WARNING,ERROR,CRITICAL} | Log level to display when program is running. (default: 20) |

| Usage Example | Description |
| --- | --- |
| `amplifilter.py -i dns_up_wan_hosts.txt -o reflectors.txt -p dns` | Scan for DNS amplifiers specified in the `dns_up_wan_hosts.txt` file, using the DNS protocol, and output working amplifiers to `reflectors.txt`. All other settings kept default. |
| `amplifilter.py -i ntp_up_wan_hosts.txt -o amplifiers.txt -p ntp -b 100 -t 10 -s "[ip], [bytes]"` | Scan for all hosts in `ntp_up_wan_hosts.txt` for NTP reflectors, but only count a host as a "working amplifier" if its response size is equal or greater than 100 bytes. Record all "working" ones in `amplifiers.txt` with their response size recorded during the scan, written in a format like `1.1.1.1, 101`, and ignore all other hosts that don't fulfil this standard. Wait up to 10 seconds before concluding that a host is not connectable. |

### Inspecting the Run Log
While scanning, the tool outputs colourful runtime logs that records results in live.

The tool also outputs statistical information after the full run to show insights of the scan.

### Further Usage
You can keep processing the hosts that are confirmed to be amplifiers. It is worth noting that there is a possibility that the hosts detected do not act as a proper amplifier in a real DDoS simulation or stress test. For example, becoming unresponsive, no longer reflecting attack traffic mid-flooding or amplification rate suddenly dropping. AmpliFilter only guarantees that the host was amplifying at the very moment during the scan.