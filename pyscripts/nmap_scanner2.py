#!/usr/bin/env python3

import subprocess
import sys
import os
import argparse
import shlex
from datetime import datetime


def run_cmd(cmd, show_cmd=True):
    """Run command with real-time output"""
    if show_cmd:
        print(f"\n\033[94m[+] {cmd}\033[0m")

    process = subprocess.Popen(
        cmd,
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True
    )

    for line in iter(process.stdout.readline, ''):
        print(line, end='')

    process.stdout.close()
    return process.wait() == 0


def has_nmap_option(args, *options):
    """Check whether any of the supplied Nmap options were provided."""
    for arg in args:
        for option in options:
            if arg == option or arg.startswith(option):
                return True
    return False


def main():

    print(r"""  _   _                          _____
 | \ | |                        / ____|
 |  \| |_ __ ___   __ _ _ __   | (___   ___ __ _ _ __  _ __   ___ _ __
 | . ` | '_ ` _ \ / _` | '_ \   \___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
 | |\  | | | | | | (_| | |_) |  ____) | (_| (_| | | | | | | |  __/ |
 |_| \_|_| |_| |_|\__,_| .__/  |_____/ \___\__,_|_| |_|_| |_|\___|_|
                       | |
                       |_|
""")

    parser = argparse.ArgumentParser(
        description='Nmap Automation Scanner - Version 2.3.0'
    )

    parser.add_argument(
        'targets',
        nargs='*',
        help='Targets to scan (IPs, ranges, CIDR)'
    )

    parser.add_argument(
        '-iL',
        '--input-file',
        help='File with targets'
    )

    parser.add_argument(
        '--no-ping',
        action='store_true',
        help='Skip host discovery'
    )

    # Parse our own arguments and leave everything else untouched.
    args, nmap_args = parser.parse_known_args()

    # ---------------------------------------------------------
    # GET TARGETS
    # ---------------------------------------------------------

    targets = []

    if args.input_file and os.path.exists(args.input_file):
        with open(args.input_file, 'r') as f:
            targets = [line.strip() for line in f if line.strip()]

    elif args.targets:
        targets = args.targets

    else:
        parser.print_help()
        print("\nExample:")
        print("  python3 scanner.py 10.10.10.5 -Pn -p23")
        print("  python3 scanner.py 10.10.10.0/24 -sU -p53")
        return

    if not targets:
        print("\033[91m[-] No targets specified\033[0m")
        return

    # ---------------------------------------------------------
    # DISPLAY PASSED NMAP OPTIONS
    # ---------------------------------------------------------

    if nmap_args:
        print(
            f"\033[93m[+] Extra Nmap options: "
            f"{' '.join(shlex.quote(x) for x in nmap_args)}\033[0m"
        )

    # ---------------------------------------------------------
    # CREATE SCAN DIRECTORY
    # ---------------------------------------------------------

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    scan_dir = f"scans_{timestamp}"

    os.makedirs(scan_dir, exist_ok=True)

    print(
        f"\033[92m[+] Scan directory: "
        f"{scan_dir}/\033[0m"
    )

    # Save targets
    targets_file = os.path.join(scan_dir, "all_targets.txt")

    with open(targets_file, 'w') as f:
        f.write('\n'.join(targets))

    print(
        f"\033[92m[+] Targets saved: "
        f"{targets_file}\033[0m"
    )

    # ---------------------------------------------------------
    # CHECK NMAP OPTIONS
    # ---------------------------------------------------------

    # If user supplied -Pn, host discovery is unnecessary.
    user_pn = has_nmap_option(nmap_args, '-Pn', '--disable-arp-ping')

    # If user supplied a port-selection option, don't perform
    # our automatic -p- full port scan.
    user_selected_ports = has_nmap_option(
        nmap_args,
        '-p',
        '--ports',
        '--top-ports',
        '-F'
    )

    # If user supplied -sC/-sV/-O/etc., don't duplicate them.
    user_service_scan = any(
        arg in nmap_args
        for arg in [
            '-sC',
            '--script',
            '-sV',
            '--version-all',
            '-O',
            '--osscan-guess'
        ]
    )

    # ---------------------------------------------------------
    # STAGE 1: HOST DISCOVERY
    # ---------------------------------------------------------

    print(f"\n\033[95m{'=' * 60}")
    print("STAGE 1: HOST DISCOVERY")
    print(f"{'=' * 60}\033[0m")

    live_hosts_file = os.path.join(
        scan_dir,
        "live-hosts.txt"
    )

    if args.no_ping or user_pn:

        if user_pn:
            print(
                "\033[93m[!] -Pn supplied. "
                "Skipping host discovery.\033[0m"
            )
        else:
            print(
                "\033[93m[!] Skipping host discovery "
                "(--no-ping)\033[0m"
            )

        with open(live_hosts_file, 'w') as f:
            f.write('\n'.join(targets))

        print(
            f"\033[92m[+] Assuming all "
            f"{len(targets)} targets are live\033[0m"
        )

    else:

        host_discovery_nmap = os.path.join(
            scan_dir,
            "host_discovery.nmap"
        )

        cmd = (
            f"nmap -sn "
            f"-iL {shlex.quote(targets_file)} "
            f"-oN {shlex.quote(host_discovery_nmap)}"
        )

        if not run_cmd(cmd):
            print(
                "\033[91m[-] Host discovery failed\033[0m"
            )
            return

        # Extract IPv4 addresses
        cmd = (
            f"grep 'Nmap scan report' "
            f"{shlex.quote(host_discovery_nmap)} "
            f"| grep -oE "
            f"'[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+' "
            f"> {shlex.quote(live_hosts_file)}"
        )

        if run_cmd(cmd, show_cmd=False):

            cmd = f"wc -l {shlex.quote(live_hosts_file)}"
            run_cmd(cmd, show_cmd=False)

        else:
            print(
                "\033[91m[-] No live hosts found\033[0m"
            )
            return

    # ---------------------------------------------------------
    # READ LIVE HOSTS
    # ---------------------------------------------------------

    with open(live_hosts_file, 'r') as f:
        live_hosts = [
            line.strip()
            for line in f
            if line.strip()
        ]

    if not live_hosts:
        print(
            "\033[91m[-] No live hosts to scan\033[0m"
        )
        return

    print(
        f"\033[92m[+] Found "
        f"{len(live_hosts)} live hosts\033[0m"
    )

    # ---------------------------------------------------------
    # STAGE 2: PORT & SERVICE SCANNING
    # ---------------------------------------------------------

    print(f"\n\033[95m{'=' * 60}")
    print("STAGE 2: PORT & SERVICE SCANNING")
    print(f"{'=' * 60}\033[0m")

    for i, host in enumerate(live_hosts, 1):

        print(
            f"\n\033[96m[ {i}/{len(live_hosts)} ] "
            f"Scanning: {host}"
        )
        print(f"{'-' * 50}\033[0m")

        # -----------------------------------------------------
        # CREATE HOST DIRECTORY
        # -----------------------------------------------------

        host_dir = os.path.join(
            scan_dir,
            host
        )

        os.makedirs(host_dir, exist_ok=True)

        # -----------------------------------------------------
        # PHASE 1: PORT SCAN
        # -----------------------------------------------------

        print(
            "\033[94m[1] Finding open ports...\033[0m"
        )

        port_scan_base = os.path.join(
            host_dir,
            "port_scan"
        )

        # If user supplied a port selection such as:
        #
        # -p23
        # -p 22,80,443
        # --top-ports 100
        # -F
        #
        # use that directly.
        #
        # Otherwise retain the original full-port scan.

        if user_selected_ports:

            port_cmd = (
                f"sudo nmap "
                f"{' '.join(shlex.quote(x) for x in nmap_args)} "
                f"{shlex.quote(host)} "
                f"-oA {shlex.quote(port_scan_base)}"
            )

        else:

            port_cmd = (
                f"sudo nmap "
                f"-p- --reason "
                f"--min-rate=10000 "
                f"{' '.join(shlex.quote(x) for x in nmap_args)} "
                f"{shlex.quote(host)} "
                f"-oA {shlex.quote(port_scan_base)}"
            )

        if not run_cmd(port_cmd):
            print(
                f"\033[91m[-] Port scan failed "
                f"for {host}\033[0m"
            )
            continue

        # -----------------------------------------------------
        # EXTRACT OPEN TCP PORTS
        # -----------------------------------------------------

        cmd = (
            f"grep '/tcp.*open' "
            f"{shlex.quote(port_scan_base)}.nmap "
            f"| cut -d'/' -f1 "
            f"| tr '\\n' ',' "
            f"| sed 's/,$//'"
        )

        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True
        )

        ports = result.stdout.strip()

        if not ports:

            print(
                f"\033[93m[!] No open TCP ports "
                f"for {host}\033[0m"
            )
            continue

        print(
            f"\033[92m[+] Open ports: "
            f"{ports}\033[0m"
        )

        # -----------------------------------------------------
        # PHASE 2: SERVICE / VERSION SCAN
        # -----------------------------------------------------

        print(
            "\033[94m[2] Running service/version scan...\033[0m"
        )

        script_scan_base = os.path.join(
            host_dir,
            "script_scan"
        )

        # If user already supplied service-scan options,
        # don't duplicate them.
        #
        # Otherwise use the original:
        # -sC -sV -O

        if user_service_scan:

            service_cmd = (
                f"sudo nmap "
                f"{' '.join(shlex.quote(x) for x in nmap_args)} "
                f"-p {shlex.quote(ports)} "
                f"{shlex.quote(host)} "
                f"-oA {shlex.quote(script_scan_base)}"
            )

        else:

            service_cmd = (
                f"sudo nmap "
                f"-sCV -O "
                f"-p {shlex.quote(ports)} "
                f"{' '.join(shlex.quote(x) for x in nmap_args)} "
                f"{shlex.quote(host)} "
                f"-oA {shlex.quote(script_scan_base)}"
            )

        run_cmd(service_cmd)

        print(
            f"\033[92m[✓] Completed scan "
            f"for {host}\033[0m"
        )

        print(
            f"\033[92m[+] Files saved in: "
            f"{host_dir}/\033[0m"
        )

    # ---------------------------------------------------------
    # FINAL SUMMARY
    # ---------------------------------------------------------

    print(f"\n\033[95m{'=' * 60}")
    print("SCAN COMPLETE")
    print(f"{'=' * 60}\033[0m")

    print(
        f"\n\033[92m[+] Total hosts scanned: "
        f"{len(live_hosts)}\033[0m"
    )

    print(
        f"\033[92m[+] All results saved in: "
        f"{scan_dir}/\033[0m"
    )

    print(
        f"\033[92m[+] Use individual XML files "
        f"for EyeWitness if needed\033[0m"
    )


if __name__ == "__main__":

    # Check if Nmap is installed
    if subprocess.run(
        ["which", "nmap"],
        capture_output=True
    ).returncode != 0:

        print(
            "\033[91m[-] Nmap not found. "
            "Install with: sudo apt install nmap\033[0m"
        )

        sys.exit(1)

    # Check root
    if os.geteuid() != 0:

        print(
            "\033[93m[!] Not running as root. "
            "Some features may need sudo.\033[0m"
        )

    main()
