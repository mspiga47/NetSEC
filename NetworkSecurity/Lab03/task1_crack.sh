#!/bin/bash
# Lab 3, Task 1: recover the Acme-WiFi passphrase and decrypt the capture.
# Requires: aircrack-ng.
set -euo pipefail

CAPTURE="capture-8-2.pcap"
BSSID="00:1A:1E:AA:DF:DF"   # the real "Acme-WiFi" AP (there is a decoy "Acme_WiFi")
SSID="Acme-WiFi"

# The IT policy fixes the format: Acme + six digits.
python3 -c "
for i in range(1_000_000):
    print(f'Acme{i:06d}')
" > wordlist.txt

aircrack-ng -w wordlist.txt -b "$BSSID" "$CAPTURE"
# -> KEY FOUND! [ Acme898136 ]

airdecap-ng -e "$SSID" -p "Acme898136" -o decrypted.pcap "$CAPTURE"

tshark -r decrypted.pcap -Y http.request.method==POST \
    -T fields -e http.request.full_uri -e http.file_data
