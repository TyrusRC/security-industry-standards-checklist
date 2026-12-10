# IOT security test cases

63 tests. Tick the box when the test passes.


## COMPONENT

- [ ] **IOT-COMPONENT-001** Make a component list from the firmware and find known vulnerabilities  
  *Severity if fail:* High | *Type:* Automated, Manual  
  *Objective:* Finds old kernels, libraries and daemons in the image.  
  *Steps:*
  1. Unpack the firmware.
  2. List the kernel, libc, web server, TLS library and other packages with versions.
  3. Compare each version with vulnerability databases.
  4. Record the fix status.
  *Example:* `binwalk -e fw.bin; syft dir:_fw.bin.extracted; grype dir:_fw.bin.extracted; uname banner in the kernel.`  
  *Expected:* No component has a known unpatched critical or high vulnerability. The vendor keeps a component list for each release.  
  *Refs:* other: GSMA CLP13_7.11; cwe: CWE-1395, CWE-1104; cheatsheet: Vulnerable_Dependency_Management_Cheat_Sheet, Dependency_Graph_SBOM_Cheat_Sheet; iot_top10: I5  
  *See:* WEB-DEP-002, WEB-DEP-003

- [ ] **IOT-COMPONENT-002** Check for unmaintained or unsupported components  
  *Severity if fail:* Medium | *Type:* Config Review  
  *Objective:* Finds parts that no longer get fixes.  
  *Steps:*
  1. List the end-of-life dates of the OS, kernel and libraries.
  2. Mark unsupported items.
  3. Check the replacement plan.
  4. Check which items cannot be updated.
  *Example:* `Document review plus version dates; compare with the vendor support policy.`  
  *Expected:* No unsupported component is in use, or the vendor limits its exposure and plans its replacement.  
  *Refs:* cwe: CWE-1104, CWE-1329; cheatsheet: Automotive_Security_Cheat_Sheet, Vulnerable_Dependency_Management_Cheat_Sheet; iot_top10: I5

- [ ] **IOT-COMPONENT-003** Review the supply chain of hardware and software parts  
  *Severity if fail:* Medium | *Type:* Config Review  
  *Objective:* Finds untrusted suppliers and changed parts.  
  *Steps:*
  1. List the chips, modules and third-party software.
  2. Ask for the supplier security terms and patch ownership.
  3. Compare the delivered part with the specification.
  4. Check the code and hardware signing of the supplier.
  *Example:* `Document review; hash compare of supplier firmware blobs with the vendor list.`  
  *Expected:* Suppliers are assessed. Patch ownership and support periods are set in contracts. Delivered parts match the specification.  
  *Refs:* other: GSMA CLP13_9.7; cheatsheet: Software_Supply_Chain_Security_Cheat_Sheet, Drone_Security_Cheat_Sheet; attack: T0862; iot_top10: I5, I10  
  *See:* WEB-DEP-005

- [ ] **IOT-COMPONENT-004** Check OS hardening and process privileges on the device  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds root-only designs, missing sandbox and weak file rights.  
  *Steps:*
  1. Get a shell on a lab unit.
  2. List the running processes and users.
  3. Check file rights and writable system paths.
  4. Check the kernel and OS hardening options.
  *Example:* `ps; ls -l; find / -perm -4000; checksec --kernel; mount output for read-only flags.`  
  *Expected:* Services run as non-root users with the least rights. System partitions are read-only where possible.  
  *Refs:* other: GSMA CLP13_8.1; cwe: CWE-250, CWE-732; cheatsheet: Secure_Product_Design_Cheat_Sheet; iot_top10: I5, I9

- [ ] **IOT-COMPONENT-005** Check the bootloader lock and the secure boot chain  
  *Severity if fail:* Critical | *Type:* Manual  
  *Objective:* Finds devices where an attacker can replace the firmware by unlocking the bootloader or skipping the signature check.  
  *Steps:*
  1. Connect to the bootloader console of a lab unit.
  2. Check whether the bootloader accepts an unlock command.
  3. Read the secure boot configuration and the root-of-trust key.
  4. Try to boot an unsigned test image in a lab.
  5. Make sure the chain of trust covers the bootloader, the kernel and the root file system.
  *Example:* `U-Boot: check "secure boot" env vars and HAB fuse state. Android Things: fastboot oem unlock. ARM: read the OTP fuse bank for secure boot enable. Try: flash a modified kernel and watch the boot log.`  
  *Expected:* The bootloader is locked on production units. Secure boot checks the signature of each stage from the bootloader to the kernel. An unsigned image does not boot.  
  *Refs:* cwe: CWE-345, CWE-1191, CWE-494; cheatsheet: Drone_Security_Cheat_Sheet, Automotive_Security_Cheat_Sheet; attack: T0893; iot_top10: I5, I10

- [ ] **IOT-COMPONENT-006** Test secure boot chain for version pin and downgrade  
  *Severity if fail:* Critical | *Type:* Manual  
  *Objective:* Find devices where secure boot anchors a chain but allows downgrading the bootloader or kernel to a known-vuln version.  
  *Steps:*
  1. Read the boot chain: ROM to bootloader to kernel to rootfs and confirm each step checks the next.
  2. Try to flash an older signed bootloader and record whether the ROM accepts it.
  3. Check the fuse-backed anti-rollback counter and read the current value.
  4. Audit the design for a counter write on every validated update.
  *Example:* `esptool.py read_fuse ; openocd flash write older.bin`  
  *Expected:* Secure boot checks each stage and the anti-rollback counter refuses a step back to an older image.  
  *Refs:* cwe: CWE-1256, CWE-1240; attack: T1200, T1554; iot_top10: I9; other: https://github.com/HackTricks-wiki/hacktricks/tree/master/src/hardware-physical-access


## DATA

- [ ] **IOT-DATA-001** Capture device traffic and find clear-text data  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds data sent without encryption on any link.  
  *Steps:*
  1. Capture traffic of the device on Wi-Fi, Ethernet and any radio.
  2. List protocols and ports.
  3. Look for credentials, tokens and data in clear text.
  4. Check MQTT, CoAP and HTTP use.
  *Example:* `Wireshark filter mqtt or coap or http; tshark -Y "http" -r cap.pcap.`  
  *Expected:* All data in transit uses TLS, DTLS or an equal secure protocol. No credential or user data appears in clear text.  
  *Refs:* other: UK Code of Practice for Consumer IoT Security provision 5, as listed in iot_map.md, GSMA CLP13_6.19; cwe: CWE-319; cheatsheet: Transport_Layer_Security_Cheat_Sheet; attack: T0842, T0830; iot_top10: I7  
  *See:* WEB-TLS-006

- [ ] **IOT-DATA-002** Test certificate validation and TLS settings of the device  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds devices that accept any certificate or old TLS versions.  
  *Steps:*
  1. Route device traffic through a proxy with a lab CA.
  2. Check if the device connects.
  3. Use an expired certificate and a wrong host name.
  4. Scan the cloud endpoint for protocol versions.
  *Example:* `mitmproxy with a lab CA; testssl.sh on the endpoint.`  
  *Expected:* The device refuses untrusted certificates. Only TLS 1.2 and TLS 1.3 with strong ciphers are used.  
  *Refs:* cwe: CWE-295, CWE-297; cheatsheet: Pinning_Cheat_Sheet, Transport_Layer_Security_Cheat_Sheet; iot_top10: I7, I3  
  *See:* WEB-TLS-010

- [ ] **IOT-DATA-003** Check sensitive data and keys in flash storage  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds secrets and personal data stored in clear text on the device.  
  *Steps:*
  1. Dump the flash of a lab unit.
  2. Unpack the file systems.
  3. Search for keys, tokens, Wi-Fi passwords and user data.
  4. Check if the storage is encrypted.
  *Example:* `flashrom -r dump.bin; binwalk -e dump.bin; strings; grep -r "BEGIN" _dump.bin.extracted.`  
  *Expected:* Secrets and personal data are encrypted or kept in a secure element. No clear key is in the flash.  
  *Refs:* other: GSMA CLP13_7.1; cwe: CWE-312, CWE-922, CWE-321; cheatsheet: Cryptographic_Storage_Cheat_Sheet, Key_Management_Cheat_Sheet, Drone_Security_Cheat_Sheet; attack: T0893; iot_top10: I7, I10  
  *See:* WEB-DATA-013

- [ ] **IOT-DATA-004** Check cryptographic algorithms, key size and random source  
  *Severity if fail:* Medium | *Type:* Manual, Code Review  
  *Objective:* Finds weak algorithms and poor random numbers.  
  *Steps:*
  1. List the crypto libraries and calls in the firmware.
  2. Check the algorithms, modes and key sizes.
  3. Check the random source and its entropy at boot.
  4. Check key use per device.
  *Example:* `strings and Ghidra search for rand(), MD5, DES, ECB; ent on random output from a lab unit.`  
  *Expected:* The device uses approved algorithms and a hardware or CSPRNG random source. Keys are unique per device.  
  *Refs:* other: GSMA CLP13_6.10, GSMA CLP12_6.2; cwe: CWE-327, CWE-330, CWE-338; cheatsheet: Key_Management_Cheat_Sheet, Cryptographic_Storage_Cheat_Sheet; iot_top10: I7  
  *See:* WEB-CRYPTO-014

- [ ] **IOT-DATA-005** Check the logging of the device for sensitive data  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds logs and diagnostic output with credentials or user data.  
  *Steps:*
  1. Turn on default logging.
  2. Use all main functions.
  3. Read the logs from the console, files and cloud.
  4. Search for secrets and personal data.
  *Example:* `logread; dmesg; serial console capture; grep for token and password.`  
  *Expected:* Logs hold no credentials or personal data. Diagnostic output is off or protected in production.  
  *Refs:* cwe: CWE-532, CWE-215; cheatsheet: Logging_Cheat_Sheet, Automotive_Security_Cheat_Sheet; iot_top10: I7, I6  
  *See:* WEB-LOG-006


## DEFENSE

- [ ] **IOT-DEFENSE-001** Review the out-of-box configuration of the device  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds insecure defaults such as open services, debug mode and weak encryption.  
  *Steps:*
  1. Reset a lab unit to factory state.
  2. Scan ports and read the default settings.
  3. List all features that are on by default.
  4. Compare with the minimum needed.
  *Example:* `nmap -p- after reset; export of the default config.`  
  *Expected:* Defaults are secure. Unneeded features are off, encryption is on and setup forces a new credential.  
  *Refs:* other: UK Code of Practice for Consumer IoT Security provision 12, as listed in iot_map.md; cwe: CWE-1188, CWE-1392; cheatsheet: Secure_Product_Design_Cheat_Sheet; iot_top10: I9  
  *See:* MOB-PRIV-011

- [ ] **IOT-DEFENSE-002** Check who can change security settings on the device  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds devices that do not let operators harden them or that let users weaken them.  
  *Steps:*
  1. List the security settings in the interface.
  2. Change each setting as owner and as a limited user.
  3. Check that a limited user cannot weaken them.
  4. Check the audit entry for each change.
  *Example:* `Web interface review; API calls with low-privilege tokens.`  
  *Expected:* Operators can raise security settings. Only authorized roles can change them and each change is logged.  
  *Refs:* other: GSMA CLP12_8.4; cwe: CWE-269, CWE-732; cheatsheet: Secure_Product_Design_Cheat_Sheet; iot_top10: I9

- [ ] **IOT-DEFENSE-003** Check that debug interfaces and test features are off in production  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds enabled UART consoles, JTAG, test accounts and debug services.  
  *Steps:*
  1. Open the case of a lab unit.
  2. Find UART and JTAG pads.
  3. Connect a logic adapter and watch the boot output.
  4. Try to get a shell or debug access.
  *Example:* `Identify pins with a multimeter; screen /dev/ttyUSB0 115200; OpenOCD on a lab unit only.`  
  *Expected:* Production units give no shell or debug access on UART or JTAG without authentication. Debug services are off.  
  *Refs:* other: GSMA CLP13_8.2; cwe: CWE-489, CWE-1191, CWE-1244; cheatsheet: Automotive_Security_Cheat_Sheet; iot_top10: I9, I10

- [ ] **IOT-DEFENSE-004** Test secure boot and image signing  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds devices that boot unsigned code.  
  *Steps:*
  1. Read the boot chain description.
  2. Write a changed image to a lab unit.
  3. Boot the unit.
  4. Check that the first stage is in ROM or locked.
  *Example:* `Programmer or bootloader console on a lab unit; read the fuse state if documented.`  
  *Expected:* Each boot stage checks the signature of the next. The device refuses to boot a changed image.  
  *Refs:* other: GSMA CLP13_6.15, GSMA CLP13_6.3, UK Code of Practice for Consumer IoT Security provision 7, as listed in iot_map.md; cwe: CWE-345, CWE-347; cheatsheet: Drone_Security_Cheat_Sheet, Automotive_Security_Cheat_Sheet; attack: T1693.001; iot_top10: I9, I10

- [ ] **IOT-DEFENSE-005** Check removable media and autorun behavior  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds devices that run or import code from USB or SD cards.  
  *Steps:*
  1. Insert a USB drive or SD card with a harmless marker script.
  2. Watch the device.
  3. Check import and update from media.
  4. Check for signature checks on media content.
  *Example:* `Marker script that only writes a file; serial console log.`  
  *Expected:* The device does not run code from media. Updates from media need a valid signature.  
  *Refs:* cheatsheet: Drone_Security_Cheat_Sheet; attack: T0895, T0847; iot_top10: I9, I10


## ECOSYSTEM

- [ ] **IOT-ECOSYSTEM-001** Test the device web interface for authentication and input flaws  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds missing login, injection and XSS in the device web interface.  
  *Steps:*
  1. Map every page and request of the web interface.
  2. Call each admin request without a login.
  3. Send special characters in each field.
  4. Check the cookie and header settings.
  *Example:* `Burp Suite; commix only in a lab for command injection checks.`  
  *Expected:* Every request needs authentication and authorization. Input is validated. The interface has no injection flaw.  
  *Refs:* other: UK Code of Practice for Consumer IoT Security provision 13, as listed in iot_map.md, GSMA CLP12_6.9; cwe: CWE-306, CWE-78, CWE-79; attack: T0819; iot_top10: I3

- [ ] **IOT-ECOSYSTEM-002** Test the cloud and back-end API used by the device  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds API calls that expose other devices or users.  
  *Steps:*
  1. Capture the API calls of the device and the app.
  2. Change the device ID in each call.
  3. Replay calls with a token from another account.
  4. Check the responses for other data.
  *Example:* `Burp Repeater; compare the responses for device A and device B.`  
  *Expected:* The API checks that the caller owns the device. Changed IDs give an error and no data.  
  *Refs:* other: GSMA CLP12_6.8, GSMA CLP12_6.12; cwe: CWE-862, CWE-863; iot_top10: I3

- [ ] **IOT-ECOSYSTEM-003** Check the companion mobile app and the device for shared trust  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds mobile app flows that let a user take control of a device they do not own.  
  *Steps:*
  1. Pair a lab device with account A.
  2. Try to pair or control it with account B.
  3. Check the ownership change and reset steps.
  4. Check what the old owner can still do.
  *Example:* `Burp Suite on the app; Frida only on a lab device; the mobile app tests are in the MOB sheet.`  
  *Expected:* Only the owner can control the device. An ownership change removes the access of the old owner.  
  *Refs:* cwe: CWE-863; cheatsheet: Automotive_Security_Cheat_Sheet; iot_top10: I3

- [ ] **IOT-ECOSYSTEM-004** Check input validation and output filtering on all device interfaces  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds interfaces that act on data without a check of type, length and range.  
  *Steps:*
  1. List all input paths: API, radio, serial, file.
  2. Send out-of-range and wrong-type values.
  3. Check the state in which the action is allowed.
  4. Check the output for internal data.
  *Example:* `Protocol client scripts for MQTT, CoAP or HTTP; compare the responses.`  
  *Expected:* The device checks type, length, range and state before it acts. Errors show no internal data.  
  *Refs:* other: UK Code of Practice for Consumer IoT Security provision 13, as listed in iot_map.md, GSMA CLP12_6.10; cwe: CWE-120; cheatsheet: Automotive_Security_Cheat_Sheet; iot_top10: I3

- [ ] **IOT-ECOSYSTEM-005** Test command messages for replay and spoofing  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds control messages that an attacker can copy and send again.  
  *Steps:*
  1. Capture a command message such as lock or open.
  2. Send it again later from another host.
  3. Change a field and send it with the old signature.
  4. Check for a counter or timestamp check.
  *Example:* `Wireshark capture; scapy or mosquitto_pub replay in a lab.`  
  *Expected:* The device rejects replayed, changed and unauthenticated commands.  
  *Refs:* cwe: CWE-345, CWE-353; cheatsheet: Drone_Security_Cheat_Sheet, Automotive_Security_Cheat_Sheet; attack: T1692, T0830; iot_top10: I3, I7


## MANAGEMENT

- [ ] **IOT-MANAGEMENT-001** Check the device inventory and the remote management channel  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds fleets that have no asset list and unauthenticated remote management.  
  *Steps:*
  1. Ask for the device inventory process.
  2. Find the remote management service.
  3. Test the authentication on the channel.
  4. Test whether one command reaches one device only.
  *Example:* `Document review plus a lab connection to the management service with a test token.`  
  *Expected:* The operator knows every device and its version. Remote management needs strong authentication and is logged.  
  *Refs:* other: GSMA CLP13_6.12, GSMA CLP12_5.7; cwe: CWE-306; attack: T0822, T0859; iot_top10: I8

- [ ] **IOT-MANAGEMENT-002** Check device monitoring, anomaly alerts and incident response  
  *Severity if fail:* Medium | *Type:* Manual, Config Review  
  *Objective:* Finds fleets where attacks produce no alert.  
  *Steps:*
  1. List the telemetry and logs the cloud receives.
  2. Make a test event: failed logins and a config change.
  3. Check that an alert fires.
  4. Check the incident response contact for the product.
  *Example:* `SIEM or cloud monitor rule list; test alert time.`  
  *Expected:* Security events create alerts. A response plan and a vulnerability disclosure contact exist.  
  *Refs:* other: GSMA CLP12_5.8, GSMA CLP13_7.2, UK Code of Practice for Consumer IoT Security provision 2 and 10, as listed in iot_map.md; cwe: CWE-778; cheatsheet: Logging_Cheat_Sheet, Automotive_Security_Cheat_Sheet; iot_top10: I8  
  *See:* WEB-LOG-014

- [ ] **IOT-MANAGEMENT-003** Test secure decommissioning and credential revocation  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds retired devices that keep access to the cloud.  
  *Steps:*
  1. Register a lab device.
  2. Remove it in the cloud console.
  3. Try to connect with its credentials.
  4. Check that the device wipes local keys.
  *Example:* `Replay the device token after removal; read the device storage after the wipe.`  
  *Expected:* A removed device loses all cloud access at once. Local keys and data are wiped.  
  *Refs:* other: GSMA CLP13_8.10; cwe: CWE-522; cheatsheet: Key_Management_Cheat_Sheet, Drone_Security_Cheat_Sheet; iot_top10: I8, I6

- [ ] **IOT-MANAGEMENT-004** Check behaviour of the device when the network or power fails  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds devices that fail open or lose their security state.  
  *Steps:*
  1. Cut the network on a lab unit.
  2. Check local functions and security checks.
  3. Cut and restore power.
  4. Check that the device returns to a safe state.
  *Example:* `Disconnect the uplink; power cycle with a controllable switch.`  
  *Expected:* The device keeps its security settings. It fails safe and joins the network again in an orderly way.  
  *Refs:* other: UK Code of Practice for Consumer IoT Security provision 9, as listed in iot_map.md, GSMA CLP13_8.9; cwe: CWE-693; cheatsheet: Secure_Product_Design_Cheat_Sheet, Automotive_Security_Cheat_Sheet; iot_top10: I8, I9


## NET

- [ ] **IOT-NET-001** Scan the device for open ports and unneeded services  
  *Severity if fail:* High | *Type:* Automated, Manual  
  *Objective:* Finds services that the device does not need, such as Telnet, FTP and debug daemons.  
  *Steps:*
  1. Power the device on a lab network.
  2. Scan all TCP and UDP ports.
  3. List each service and its version.
  4. Compare with the documented service list.
  *Example:* `nmap -sS -sU -p- -sV --top-ports 1000 device; masscan on a lab range only.`  
  *Expected:* Only documented services listen. Telnet, FTP and debug services are off. Each service needs authentication.  
  *Refs:* other: UK Code of Practice for Consumer IoT Security provision 6, as listed in iot_map.md; cwe: CWE-306, CWE-1188; attack: T0883, T0866; iot_top10: I2

- [ ] **IOT-NET-002** Check the services of the device for known vulnerable versions  
  *Severity if fail:* High | *Type:* Automated  
  *Objective:* Finds old daemons with public vulnerabilities.  
  *Steps:*
  1. Read the version banner of each service.
  2. Check each version in vulnerability databases.
  3. Check for unpatched web server and UPnP builds.
  4. Record the fixed version.
  *Example:* `nmap -sV --script vulners device; compare with NVD.`  
  *Expected:* No service version has a known unpatched vulnerability.  
  *Refs:* cwe: CWE-1395; cheatsheet: Vulnerable_Dependency_Management_Cheat_Sheet; attack: T0866, T0819; iot_top10: I2, I5  
  *See:* WEB-DEP-003

- [ ] **IOT-NET-003** Test the device for exposure to the internet  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds devices that open ports to the internet through UPnP or default NAT rules.  
  *Steps:*
  1. Check if the device asks the router to open ports.
  2. Scan the public address of the lab network from outside.
  3. Check for cloud relay use instead of inbound ports.
  4. Record each reachable service.
  *Example:* `upnpc -l on the lab network; external nmap scan of the lab WAN address.`  
  *Expected:* The device opens no inbound port to the internet. Remote access uses an authenticated outbound cloud channel.  
  *Refs:* cwe: CWE-306; attack: T0883, T0822; iot_top10: I2

- [ ] **IOT-NET-004** Test network services with malformed input and long input  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds crashes and memory errors in the parsers of the device.  
  *Steps:*
  1. Pick one network service.
  2. Send over-long and malformed fields in a lab.
  3. Watch the device for crash, reboot or hang.
  4. Record the input that caused it.
  *Example:* `Boofuzz or a protocol fuzzer on a lab device; serial console log for crash traces.`  
  *Expected:* The service rejects bad input with an error. The device does not crash or reboot.  
  *Refs:* cwe: CWE-120, CWE-787, CWE-125; attack: T0814; iot_top10: I2

- [ ] **IOT-NET-005** Check wireless interfaces for weak pairing and open access  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds Wi-Fi, Bluetooth and radio links with weak pairing or no encryption.  
  *Steps:*
  1. List all radio interfaces of the device.
  2. Capture the pairing and the data with a sniffer.
  3. Check the encryption and the pairing method.
  4. Try to join without a user action.
  *Example:* `Wireshark with a monitor mode adapter; Bluetooth sniffer; nRF Sniffer on a lab device.`  
  *Expected:* Radio links use encryption and authenticated pairing. The device does not join or pair without a user action.  
  *Refs:* cwe: CWE-319; cheatsheet: Drone_Security_Cheat_Sheet; attack: T0887, T0830; iot_top10: I2, I7

- [ ] **IOT-NET-006** Test BLE pairing mode for unauthenticated access  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds Bluetooth Low Energy devices that accept connections without user confirmation or a passkey.  
  *Steps:*
  1. Put the device in pairing mode.
  2. Capture the pairing exchange with a BLE sniffer.
  3. Check the pairing method used (Just Works, Passkey, Numeric Comparison or OOB).
  4. Try to pair from a second phone or host without a user action on the device.
  5. Try to read and write GATT characteristics after pairing.
  6. Check whether the device accepts a reconnect from a cloned address.
  *Example:* `nRF Connect app on a test phone; Ubertooth or nRF Sniffer for the pairing capture; gatttool -b <addr> --char-read -a <handle> for GATT reads.`  
  *Expected:* The device uses Passkey Entry, Numeric Comparison or OOB pairing. Just Works mode is not used for sensitive functions. The device rejects connections without a user action.  
  *Refs:* cwe: CWE-287, CWE-306; cheatsheet: Drone_Security_Cheat_Sheet; attack: T0887; iot_top10: I2, I1

- [ ] **IOT-NET-007** Test CoAP and MQTT transport security and authentication  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds IoT protocol endpoints that accept connections without TLS or without credentials.  
  *Steps:*
  1. Identify the CoAP and MQTT endpoints that the device uses.
  2. Connect to the MQTT broker without credentials from a lab host.
  3. Subscribe to a wildcard topic and read the messages.
  4. Send a CoAP GET to each resource without a DTLS session.
  5. Check whether the broker or server requires TLS and authentication.
  6. Check the topic or resource ACL for the test client.
  *Example:* `MQTT: mosquitto_sub -h broker -t "#" -v without credentials. CoAP: coap-client -m get coap://device/.well-known/core. With TLS: mosquitto_sub --cafile ca.pem --cert client.pem --key client.key.`  
  *Expected:* MQTT requires TLS and client authentication. Topic ACLs limit each client to its own topics. CoAP uses DTLS. Anonymous connections are rejected.  
  *Refs:* cwe: CWE-319, CWE-306, CWE-285; attack: T0830, T0883; iot_top10: I2, I7

- [ ] **IOT-NET-008** Test BLE pairing for Just Works downgrade  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Find BLE peripherals that let a passive attacker force Just Works pairing and sniff the link key.  
  *Steps:*
  1. List BLE services the device advertises and record the IO capabilities.
  2. Try pairing with a controller that advertises NoInputNoOutput and read the response.
  3. Sniff the pairing handshake with ubertooth or nRF52 and record the link key.
  4. Check the device for Secure Connections only and a minimum security mode of 4.
  *Example:* `bluetoothctl ; sudo btmon ; hcitool lescan`  
  *Expected:* The device refuses Just Works pairing and needs Secure Connections with out-of-band or passkey entry.  
  *Refs:* cwe: CWE-287, CWE-327; attack: T1200; iot_top10: I3; other: https://github.com/HackTricks-wiki/hacktricks/tree/master/src/radio-hacking

- [ ] **IOT-NET-009** Test Zigbee join for network key capture in the clear  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Find Zigbee networks that use the Trust Center default link key or leak the network key during device join.  
  *Steps:*
  1. Scan 2.4 GHz Zigbee channels with a KillerBee adapter and capture join traffic.
  2. Try to join as a new device and record the transport-key APS frame.
  3. Decrypt the network key with the default ZigBeeAlliance09 key.
  4. Check the gateway for install-code pairing and Centralized Security on each join.
  *Example:* `zbstumbler ; zbdump -c 15 -w pcap ; zbscapy decrypt`  
  *Expected:* Join uses install-code pairing, the default Link Key is off, and network keys never travel in the clear.  
  *Refs:* cwe: CWE-321, CWE-326; attack: T1200; iot_top10: I3; other: https://github.com/HackTricks-wiki/hacktricks/tree/master/src/radio-hacking


## OT

- [ ] **IOT-OT-001** Check automotive cybersecurity management system against UNECE R155 and ISO 21434  
  *Severity if fail:* High | *Type:* Config Review  
  *Objective:* Finds vehicle programmes without an approved CSMS or without TARA evidence for each ECU.  
  *Steps:*
  1. Ask for the CSMS certificate issued under UN R155 and the scope statement.
  2. Read the TARA (threat analysis and risk assessment) coverage per vehicle platform and per ECU.
  3. Confirm supplier contracts carry ISO 21434 obligations and incident reporting duties.
  4. Review post-production monitoring, vulnerability handling and OTA update records.
  *Example:* `Document review against UN R155 Annex 5 Table A1 and ISO 21434 clause 8-15`  
  *Expected:* A current CSMS certificate exists. Every in-scope ECU has a TARA with reviewed residual risks and a post-production plan.  
  *Refs:* nist_800_53: PM-11, SR-3; other: UNECE R155 Cyber security and CSMS, ISO/SAE 21434 Road vehicles cybersecurity engineering

- [ ] **IOT-OT-002** Check medical device lifecycle against IEC 62304 and FDA premarket guidance  
  *Severity if fail:* High | *Type:* Config Review  
  *Objective:* Finds medical software without a current risk file, an SBOM or a vulnerability-handling process.  
  *Steps:*
  1. Read the IEC 62304 software safety classification (A, B or C) and the files that support it.
  2. Confirm a current SBOM in SPDX or CycloneDX exists and is shared with operators.
  3. Review the vulnerability-handling plan and the mean time to publish advisories.
  4. Compare the submission with the FDA premarket cybersecurity guidance (2023).
  *Example:* `Document review; SBOM parse (cyclonedx-cli validate); CSAF or coordinated-disclosure page check`  
  *Expected:* Safety class is justified. A current SBOM is shared. Vulnerability handling meets premarket and postmarket requirements.  
  *Refs:* cheatsheet: Dependency_Graph_SBOM_Cheat_Sheet; cwe: CWE-1395; other: IEC 62304 Medical device software, software life cycle processes, FDA Premarket Submissions for Management of Cybersecurity in Medical Devices (2023)

- [ ] **IOT-OT-003** Check LoRaWAN join procedure and key management  
  *Severity if fail:* High | *Type:* Manual, Config Review  
  *Objective:* Finds deployments that use ABP with static keys or that leak the join-server root keys.  
  *Steps:*
  1. List devices and their activation mode (OTAA or ABP).
  2. For OTAA, read the AppKey storage on the device and the join-server configuration.
  3. For ABP, record the number of devices that share NwkSKey or AppSKey values.
  4. Observe the join accept exchange and check the DevNonce replay window.
  *Example:* `Join-server configuration review; packet capture with sniffer or gateway pcap; vendor key-storage documentation`  
  *Expected:* OTAA is used where possible with unique AppKeys. ABP devices have unique session keys and documented rotation. DevNonce replays are rejected.  
  *Refs:* cwe: CWE-326, CWE-294; other: LoRa Alliance LoRaWAN Specification L2 1.0.4, LoRa Alliance LoRaWAN Backend Interfaces 1.0 security notes

- [ ] **IOT-OT-004** Check Matter commissioning and device attestation certificates  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds Matter devices that accept commissioning without a valid Device Attestation Certificate chain.  
  *Steps:*
  1. Read the device data sheet for the certified vendor ID and product ID.
  2. Trigger a factory reset and start commissioning with chip-tool.
  3. Capture the attestation and confirm a valid DAC chain up to the Matter PAI and PAA.
  4. Try to commission with a self-signed DAC and confirm the commissioner rejects it.
  *Example:* `chip-tool pairing ble-wifi 1234 <ssid> <psk> <setup_code> <discriminator>; wireshark Matter dissector`  
  *Expected:* Commissioning succeeds only for a device with a valid DAC chain. Self-signed or wrong-vendor DACs are rejected.  
  *Refs:* cwe: CWE-295, CWE-345; other: CSA Matter Specification 1.3 Chapter 6 Commissioning, CSA Matter Certification Declaration reference

- [ ] **IOT-OT-005** Check Z-Wave S2 secure pairing and inclusion mode  
  *Severity if fail:* Medium | *Type:* Manual, Config Review  
  *Objective:* Finds Z-Wave networks that accept S0 or unauthenticated inclusion for devices that support S2.  
  *Steps:*
  1. List included devices and the Security Class used (S0, S2 Unauthenticated, S2 Authenticated, S2 Access Control).
  2. For each S2-capable device, confirm the pairing used Authenticated or Access Control with a DSK check.
  3. Try to include a test node with S0 to a controller configured for S2 only and confirm failure.
  *Example:* `Controller UI inventory; Z/IP Gateway log; vendor sniffer (Z-Wave Zniffer)`  
  *Expected:* S2-capable devices are paired with Authenticated or Access Control class. S0 is used only for legacy devices and is flagged.  
  *Refs:* cwe: CWE-294, CWE-326; other: Z-Wave Alliance Security 2 Command Class specification

- [ ] **IOT-OT-006** Check Thread network credential hygiene and commissioning roles  
  *Severity if fail:* Medium | *Type:* Manual, Config Review  
  *Objective:* Finds Thread networks where the network key leaks or where any device can take the commissioner role.  
  *Steps:*
  1. Read the Thread Border Router configuration and confirm a strong network name and PSKc.
  2. Confirm commissioning uses the External Commissioner flow with a vetted mobile app.
  3. Rotate the network key and confirm every device roams without a reset.
  4. Audit who holds the Thread Credentials pairing code and where it is stored.
  *Example:* `OpenThread Border Router dashboard; ot-ctl state; vendor commissioner app logs`  
  *Expected:* Credentials are strong and stored in a protected location. External commissioning is limited to approved operators. Key rotation works without a service break.  
  *Refs:* cwe: CWE-798, CWE-326; other: Thread Group Thread 1.3.0 specification, Commissioning


## PASSWORD

- [ ] **IOT-PASSWORD-001** Find default and shared credentials on the device  
  *Severity if fail:* Critical | *Type:* Manual  
  *Objective:* Finds devices that ship with the same login on every unit.  
  *Steps:*
  1. Read the quick start guide and the label for default logins.
  2. Log in to each interface with the default login.
  3. Reset two devices to factory state.
  4. Compare the credentials of the two devices.
  *Example:* `nmap -sV -p- device; hydra is not needed: try only the vendor documented login on a lab unit.`  
  *Expected:* Each device has a unique credential or forces a new one at first use. A reset never restores a shared default.  
  *Refs:* other: UK Code of Practice for Consumer IoT Security provision 1, as listed in iot_map.md, GSMA CLP13_6.8; cwe: CWE-1392, CWE-1393, CWE-1391; attack: T1694.001; iot_top10: I1, I9

- [ ] **IOT-PASSWORD-002** Search the firmware for hard-coded passwords and keys  
  *Severity if fail:* Critical | *Type:* Manual, Automated  
  *Objective:* Finds credentials and backdoor accounts inside the firmware image.  
  *Steps:*
  1. Get the firmware image from the vendor site or the device.
  2. Unpack it with binwalk -e.
  3. Search the files for passwd, shadow, keys and strings.
  4. Test each found account on a lab device.
  *Example:* `binwalk -e fw.bin; firmwalker.sh _fw.bin.extracted; strings -n 8 bin/* | grep -i pass; cat etc/shadow.`  
  *Expected:* The firmware holds no hard-coded password, key or backdoor account. All secrets are made per device.  
  *Refs:* other: UK Code of Practice for Consumer IoT Security provision 4, as listed in iot_map.md; cwe: CWE-798, CWE-259, CWE-321; cheatsheet: Key_Management_Cheat_Sheet, Secrets_Management_Cheat_Sheet; attack: T1694.002; iot_top10: I1, I7  
  *See:* WEB-CRYPTO-018

- [ ] **IOT-PASSWORD-003** Test password policy and lock-out on the device interfaces  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds weak passwords and unlimited guessing on web, SSH and Telnet.  
  *Steps:*
  1. List every interface that accepts a password.
  2. Set a short and a common password.
  3. Send 20 wrong logins in a row to a lab unit.
  4. Check for a delay, a lock or an alert.
  *Example:* `Burp Intruder at low rate on the device web login; nmap --script ssh-auth-methods.`  
  *Expected:* The device rejects weak passwords. Repeated wrong logins cause a delay or a lock.  
  *Refs:* cwe: CWE-1391; cheatsheet: Password_Storage_Cheat_Sheet; attack: T0859; iot_top10: I1

- [ ] **IOT-PASSWORD-004** Check how the device stores and checks user passwords  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds clear text and weak hashes in device databases.  
  *Steps:*
  1. Find the password file or database in the extracted firmware.
  2. Read the stored value format.
  3. Identify the hash type and salt.
  4. Check the hash cost.
  *Example:* `cat etc/shadow; sqlite3 config.db .dump; look for crypt prefixes $1$, $5$, $6$, $y$.`  
  *Expected:* Passwords are stored with a salted, slow hash such as Argon2id, bcrypt or PBKDF2.  
  *Refs:* cwe: CWE-256, CWE-257, CWE-916; cheatsheet: Password_Storage_Cheat_Sheet; iot_top10: I1, I7  
  *See:* WEB-CRYPTO-013

- [ ] **IOT-PASSWORD-005** Check device-to-cloud identity and mutual authentication  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds devices that share one cloud key or do not prove their identity.  
  *Steps:*
  1. Capture the device enrollment.
  2. Compare the device credentials of two units.
  3. Present one device credential from another device in a lab.
  4. Check that the cloud rejects the copy.
  *Example:* `Wireshark and a lab proxy; compare client certificates or tokens of two devices.`  
  *Expected:* Each device has its own identity. The cloud rejects a credential that comes from a different unit or is revoked.  
  *Refs:* other: GSMA CLP13_6.20, GSMA CLP13_7.6; cwe: CWE-306, CWE-798; iot_top10: I1, I3


## PHYSICAL

- [ ] **IOT-PHYSICAL-001** Review the casing, ports and tamper protection of the device  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds exposed ports and a casing that gives easy access to the board.  
  *Steps:*
  1. List all external ports and buttons.
  2. Open the casing.
  3. Check for tamper switches and seals.
  4. Check for labeled debug pads.
  *Example:* `Visual inspection with a camera and a multimeter.`  
  *Expected:* Unused ports are closed. The casing shows tamper evidence. Debug pads are removed or locked.  
  *Refs:* other: GSMA CLP13_7.3; cheatsheet: Drone_Security_Cheat_Sheet; iot_top10: I10

- [ ] **IOT-PHYSICAL-002** Test flash and memory extraction  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds devices where an attacker can read the firmware and secrets from the chip.  
  *Steps:*
  1. Identify the flash chip.
  2. Try an in-circuit read in a lab.
  3. Check the dump for clear data.
  4. Check read-out protection fuses.
  *Example:* `flashrom with a clip programmer; binwalk on the dump.`  
  *Expected:* Read-out protection or storage encryption stops the use of a dump. Secrets are not in clear text.  
  *Refs:* other: GSMA CLP13_7.1, GSMA CLP13_9.4; cwe: CWE-312, CWE-1191; cheatsheet: Drone_Security_Cheat_Sheet, Cryptographic_Storage_Cheat_Sheet; attack: T0893; iot_top10: I10, I7

- [ ] **IOT-PHYSICAL-003** Test the physical access of lost or captured devices to cloud accounts  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds devices that give a finder access to the account or network.  
  *Steps:*
  1. Take a lab device with a paired account.
  2. Read stored tokens and Wi-Fi settings.
  3. Use them from another host.
  4. Check the revocation steps for the owner.
  *Example:* `Extract the tokens from the lab dump; replay them against the lab cloud.`  
  *Expected:* A stolen device does not give lasting access. The owner can revoke the device and its tokens.  
  *Refs:* cwe: CWE-922, CWE-522; cheatsheet: Drone_Security_Cheat_Sheet, Automotive_Security_Cheat_Sheet; attack: T0859; iot_top10: I10, I8

- [ ] **IOT-PHYSICAL-004** Check side channels and fault injection protection for high-risk devices  
  *Severity if fail:* Info | *Type:* Config Review  
  *Objective:* Finds secrets that leak through power analysis or glitches.  
  *Steps:*
  1. Decide if the threat model includes lab attackers.
  2. Check the secure element or crypto chip data sheet.
  3. Check for glitch and temperature monitors.
  4. Review any lab test report.
  *Example:* `Document review: certification reports, chip data sheets.`  
  *Expected:* Devices with high risk use certified secure elements. The vendor holds a test report.  
  *Refs:* other: GSMA CLP13_9.6, GSMA CLP13_9.3; iot_top10: I10

- [ ] **IOT-PHYSICAL-005** Test JTAG and UART debug port access and lock state  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds active debug interfaces that give shell or memory access to an attacker with physical access.  
  *Steps:*
  1. Open the casing and find the JTAG and UART pads on the board.
  2. Connect a logic analyzer or bus pirate to each pad.
  3. Try to get a JTAG connection with OpenOCD or a vendor tool.
  4. Try to get a UART console at common baud rates.
  5. Check whether the debug port gives a root shell, a bootloader prompt or memory read access.
  6. Make sure the production fuses disable JTAG and UART gives no shell.
  *Example:* `UART: screen /dev/ttyUSB0 115200 on each candidate pad. JTAG: openocd -f interface/ftdi.cfg -f target/chip.cfg. Check the boot log for shell prompts.`  
  *Expected:* JTAG is disabled by hardware fuses on production units. UART gives no interactive shell and no bootloader access. Debug output is off or shows no secrets.  
  *Refs:* cwe: CWE-1191, CWE-489; cheatsheet: Drone_Security_Cheat_Sheet; attack: T0893; iot_top10: I10

- [ ] **IOT-PHYSICAL-006** Test UART debug console for root shell exposure  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Find devices that drop to a root shell or bootloader on UART with no password after power-up.  
  *Steps:*
  1. Locate UART pads on the PCB and confirm pin levels with a logic analyzer.
  2. Attach a USB-TTL adapter at the common baud rates and record boot output.
  3. Try to interrupt bootloader with Ctrl-C and read for a shell prompt.
  4. Check the device config for console disabled on the production build.
  *Example:* `picocom -b 115200 /dev/ttyUSB0 ; interrupt with Ctrl-C at U-Boot prompt`  
  *Expected:* UART is disabled on production, or the boot sequence asks for a strong password and bootloader is locked.  
  *Refs:* cwe: CWE-1263, CWE-287; attack: T1200; iot_top10: I9; other: https://github.com/HackTricks-wiki/hacktricks/tree/master/src/hardware-physical-access

- [ ] **IOT-PHYSICAL-007** Test SPI flash dump for secret and key material  
  *Severity if fail:* Critical | *Type:* Manual  
  *Objective:* Find devices whose external SPI flash holds plaintext credentials, keys or cloud tokens that a desolder dump reveals.  
  *Steps:*
  1. Identify the SPI flash chip and connect a programmer with a SOIC-8 clip.
  2. Dump the chip contents with flashrom and extract the filesystem with binwalk.
  3. Grep the extracted filesystem for keys, cloud tokens and WPA-PSK strings.
  4. Check the design for external flash encryption with a per-device key.
  *Example:* `flashrom -p ch341a_spi -r dump.bin ; binwalk -e dump.bin ; grep -r 'BEGIN PRIVATE KEY' _dump.bin.extracted/`  
  *Expected:* External flash is encrypted with a per-device key or holds no cleartext secret.  
  *Refs:* cwe: CWE-312, CWE-311; attack: T1200; iot_top10: I9; other: https://github.com/HackTricks-wiki/hacktricks/tree/master/src/hardware-physical-access


## PRIVACY

- [ ] **IOT-PRIVACY-001** Map the personal data that the device and its cloud collect  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds data that the device collects without need or without notice.  
  *Steps:*
  1. Capture device, app and cloud traffic during normal use.
  2. List all data types: audio, video, location, identifiers.
  3. Compare with the privacy notice.
  4. Mark data without a stated purpose.
  *Example:* `Wireshark and mitmproxy in a lab; field list against the notice.`  
  *Expected:* The device sends only data that is needed and named in the notice. Sensors do not record without a user signal.  
  *Refs:* other: UK Code of Practice for Consumer IoT Security provision 8, as listed in iot_map.md, GSMA CLP11_6; cwe: CWE-359, CWE-201; iot_top10: I6  
  *See:* MOB-PRIV-004

- [ ] **IOT-PRIVACY-002** Test removal of personal data at factory reset and transfer of ownership  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds data that stays on a device after reset or sale.  
  *Steps:*
  1. Fill a lab device with test user data.
  2. Do a factory reset.
  3. Read the flash with a programmer or from a shell.
  4. Search the dump for the test data.
  *Example:* `Dump flash with flashrom or a serial shell; strings and grep for test data.`  
  *Expected:* A factory reset removes all personal data and credentials. Users get clear steps to delete data.  
  *Refs:* other: UK Code of Practice for Consumer IoT Security provision 11, as listed in iot_map.md, GSMA CLP13_8.10; cwe: CWE-212, CWE-312; cheatsheet: Drone_Security_Cheat_Sheet; iot_top10: I6, I8

- [ ] **IOT-PRIVACY-003** Check unique device identifiers and metadata for tracking  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds identifiers that let others track users.  
  *Steps:*
  1. Capture radio and cloud traffic.
  2. Look for fixed MAC, serial and device ID values.
  3. Compare the values over time and place.
  4. Check what third parties receive.
  *Example:* `Wireshark; Bluetooth sniffer for static addresses.`  
  *Expected:* Identifiers are random or rotate where possible. Metadata is not shared without a stated need.  
  *Refs:* other: GSMA CLP13_7.8, GSMA CLP13_8.11; cwe: CWE-359; iot_top10: I6

- [ ] **IOT-PRIVACY-004** Check consent, privacy controls and third-party sharing for the device  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds sharing with partners without consent and no control for the user.  
  *Steps:*
  1. Read the setup flow for consent steps.
  2. Look for privacy settings in the app.
  3. Capture traffic to third-party hosts.
  4. Withdraw consent and capture again.
  *Example:* `mitmproxy host list before and after consent change.`  
  *Expected:* Users can give and withdraw consent. Sharing with third parties stops after withdrawal.  
  *Refs:* other: UK Code of Practice for Consumer IoT Security provision 8, as listed in iot_map.md, GSMA CLP12_7.4, GSMA CLP12_8.3; cwe: CWE-359; iot_top10: I6  
  *See:* PRIV-CONSENT-003, PRIV-SHARE-001


## UPDATE

- [ ] **IOT-UPDATE-001** Check that firmware updates are signed and the device checks the signature  
  *Severity if fail:* Critical | *Type:* Manual  
  *Objective:* Finds devices that install unsigned or changed firmware.  
  *Steps:*
  1. Get an update package.
  2. Change one byte in a lab copy.
  3. Try to install it.
  4. Try to install a package with a wrong signature.
  *Example:* `binwalk the package; openssl dgst -verify; flash the changed copy only on a lab unit.`  
  *Expected:* The device rejects firmware with a missing or wrong signature.  
  *Refs:* other: UK Code of Practice for Consumer IoT Security provision 3, as listed in iot_map.md, GSMA CLP13_6.11, GSMA CLP13_7.5; cwe: CWE-347, CWE-494, CWE-345; cheatsheet: Drone_Security_Cheat_Sheet, Automotive_Security_Cheat_Sheet, Software_Supply_Chain_Security_Cheat_Sheet; attack: T1693.001, T1693; iot_top10: I4

- [ ] **IOT-UPDATE-002** Test the update channel for transport protection  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds update downloads over HTTP or TLS without certificate checks.  
  *Steps:*
  1. Capture an update check and download.
  2. Look at the protocol and the certificate checks.
  3. Serve a lab response from a proxy.
  4. Check what the device does.
  *Example:* `mitmproxy with a lab CA; Wireshark.`  
  *Expected:* The device gets updates over TLS with certificate validation. It rejects a proxy response.  
  *Refs:* cwe: CWE-319, CWE-295; cheatsheet: Automotive_Security_Cheat_Sheet; attack: T0830; iot_top10: I4, I7

- [ ] **IOT-UPDATE-003** Test anti-rollback of firmware  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds devices that accept older vulnerable firmware.  
  *Steps:*
  1. Record the current firmware version.
  2. Get an older signed package.
  3. Try to install it in a lab.
  4. Check the version counter in the bootloader.
  *Example:* `Install an older signed image on a lab unit; read the version from the console.`  
  *Expected:* The device refuses older firmware versions. A version counter in protected storage enforces this.  
  *Refs:* cwe: CWE-1329; cheatsheet: Drone_Security_Cheat_Sheet, Automotive_Security_Cheat_Sheet; iot_top10: I4

- [ ] **IOT-UPDATE-004** Test interrupted updates and recovery  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds devices that stay broken or unprotected after a failed update.  
  *Steps:*
  1. Start an update on a lab unit.
  2. Cut power at 50 percent.
  3. Power on again.
  4. Check the version, the state and the signature check.
  *Example:* `Controllable power switch; serial console log.`  
  *Expected:* The device boots a known good image or a signed recovery image. It never runs half-written code.  
  *Refs:* cwe: CWE-345; cheatsheet: Automotive_Security_Cheat_Sheet; attack: T0800; iot_top10: I4, I8

- [ ] **IOT-UPDATE-005** Check update notices and the published support period  
  *Severity if fail:* Low | *Type:* Config Review, Manual  
  *Objective:* Finds products with no update notice or published end of support.  
  *Steps:*
  1. Find the update notice in the app or the device.
  2. Read the support period in the documentation.
  3. Check the update steps for a normal user.
  4. Check the notice for the reason of the update.
  *Example:* `Document review: support policy, release notes, update UI.`  
  *Expected:* Users see update notices with the reason. The vendor publishes a minimum support period.  
  *Refs:* other: UK Code of Practice for Consumer IoT Security provision 3, as listed in iot_map.md; iot_top10: I4, I8

- [ ] **IOT-UPDATE-006** Check firmware rollback protection and version enforcement  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds devices that accept a downgrade to a known vulnerable version through a replay or manual flash.  
  *Steps:*
  1. Read the anti-rollback counter or version fuse from the bootloader.
  2. Try to install a signed firmware package that is one major version older in a lab.
  3. Try to write an older image directly to flash in a lab.
  4. Make sure the bootloader or secure element rejects each downgrade try.
  5. Check that the rollback counter advances on each update.
  *Example:* `Read the counter: fw_printenv rollback_index; flash an older signed image with the vendor tool and read the error; check the OTP fuse with a JTAG read in a lab.`  
  *Expected:* The device refuses to boot firmware older than the rollback counter. The counter sits in one-time-programmable storage or a secure element and advances with each update.  
  *Refs:* cwe: CWE-1329, CWE-345; cheatsheet: Drone_Security_Cheat_Sheet, Automotive_Security_Cheat_Sheet; iot_top10: I4  
  *See:* IOT-UPDATE-003

- [ ] **IOT-UPDATE-007** Test OTA firmware update for signature and rollback  
  *Severity if fail:* Critical | *Type:* Manual  
  *Objective:* Find devices that accept unsigned firmware or that let an attacker roll back to a vulnerable version.  
  *Steps:*
  1. Capture the OTA update flow on a captive proxy and record the manifest and binary.
  2. Replace the binary with a modified copy and resubmit the update.
  3. Push an older signed firmware and record whether the device accepts the version.
  4. Check that the update checks a signature chain and a monotonic version counter.
  *Example:* `mitmproxy -p 8080 ; curl --data-binary @evil.bin https://ota/update`  
  *Expected:* Updates need a chained signature, and a rollback to an earlier signed version is refused.  
  *Refs:* cwe: CWE-494, CWE-347; attack: T1195.002; iot_top10: I9; other: https://github.com/HackTricks-wiki/hacktricks/tree/master/src/hardware-physical-access
