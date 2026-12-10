# DESKTOP security test cases

77 tests. Tick the box when the test passes.


## AUTH

- [ ] **DESK-AUTH-001** Test the login for bypass by changing client state  
  *Severity if fail:* Critical | *Type:* Manual  
  *Objective:* Finds checks that only run in the client and that a user can change or skip.  
  *Steps:*
  1. Find where the client decides that a user is logged in.
  2. Change the local flag, config value or return value with a debugger.
  3. Try to open a protected screen.
  4. Send the server calls without the login step.
  *Example:* `dnSpy breakpoint on the login method; Burp Suite replay of API calls with no token.`  
  *Expected:* The server decides on access. A changed client flag does not give access to protected data or functions.  
  *Refs:* cwe: CWE-306, CWE-285; asvs: V2.2.2; desktop_top10: DA2, DA5

- [ ] **DESK-AUTH-002** Check that sessions end at logout, timeout and lock  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds sessions and tokens that stay valid after the user leaves.  
  *Steps:*
  1. Log in and note the session token or ticket.
  2. Log out and replay the token against the server.
  3. Leave the client idle and test again after the timeout.
  4. Check the token files on disk after logout.
  *Example:* `Burp Repeater or curl with the old token; Procmon on the profile folder.`  
  *Expected:* The server rejects the old token. The client deletes local tokens. The idle timeout locks the client.  
  *Refs:* asvs: V7.3.1; desktop_top10: DA2  
  *See:* WEB-SESS-017, WEB-SESS-019

- [ ] **DESK-AUTH-003** Check hardware logins for a second factor  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds RFID, smart card or USB key logins that work without a PIN.  
  *Steps:*
  1. List the hardware factors that the client accepts.
  2. Present a copied or lost device in a test setup.
  3. Check if the client asks for a PIN or password.
  4. Check the lock-out rules after wrong PINs.
  *Example:* `Test device in a lab; check client logs for the PIN prompt and the count of failed tries.`  
  *Expected:* A hardware device alone does not give access. The client asks for a PIN or password and locks after repeated failures.  
  *Refs:* cwe: CWE-306; desktop_top10: DA2

- [ ] **DESK-AUTH-004** Check kiosk and shared-device modes for authentication gaps  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds public or emergency modes that skip login and give too much access.  
  *Steps:*
  1. List the modes that run without login.
  2. Try to leave the kiosk shell with keys and dialogs.
  3. Open file dialogs and help links.
  4. List the data and functions reachable in each mode.
  *Example:* `Keyboard shortcuts such as Alt+Tab and Ctrl+Alt+Del on a test machine; record each escape path.`  
  *Expected:* Modes with no login expose only the planned functions. The user cannot reach the OS shell, files or admin functions.  
  *Refs:* desktop_top10: DA2, DA6

- [ ] **DESK-AUTH-005** Check stored credentials and the remember-me feature  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds saved passwords and tokens that others can read.  
  *Steps:*
  1. Turn on remember me and log in.
  2. Search the profile folder, registry and credential store for the secret.
  3. Check file and key access rights.
  4. Check the token life time.
  *Example:* `Procmon filter on the client process; reg query HKCU\Software\Vendor; strings on profile files.`  
  *Expected:* The client stores only a short-lived token in the OS credential store. It stores no password in clear or reversible form.  
  *Refs:* cwe: CWE-522, CWE-256, CWE-257; cheatsheet: Password_Storage_Cheat_Sheet; desktop_top10: DA2, DA3


## AUTHZ

- [ ] **DESK-AUTHZ-001** Check install folders and config files for weak permissions  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds files that low-privilege users can change.  
  *Steps:*
  1. List the install folders and the data folders.
  2. Read the access rights with icacls or ls -l.
  3. Look for write rights for Users, Everyone or other.
  4. Try to change a config file and a binary as a normal user.
  *Example:* `icacls "C:\Program Files\Vendor" /T; accesschk.exe -uwdqs Users; find / -perm -o+w on Linux.`  
  *Expected:* Only administrators can change program files. User data folders are readable only by the owner.  
  *Refs:* cwe: CWE-276, CWE-732; wstg: WSTG-CONF-09; desktop_top10: DA5

- [ ] **DESK-AUTHZ-002** Check the privilege level of the client and its services  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds processes that run as administrator, root or SYSTEM without need.  
  *Steps:*
  1. List all processes and services that the product installs.
  2. Read the account of each process.
  3. Check for setuid or setgid bits on Linux binaries.
  4. Find which functions need elevation.
  *Example:* `Process Explorer user column; sc qc service; find / -perm -4000 -user root.`  
  *Expected:* Each process runs with the lowest rights it needs. No binary has setuid or setgid without need.  
  *Refs:* cwe: CWE-250, CWE-269; cheatsheet: Secure_Product_Design_Cheat_Sheet; desktop_top10: DA5

- [ ] **DESK-AUTHZ-003** Check registry keys and settings that carry security decisions  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds registry values or policy files that a normal user can change to bypass controls.  
  *Steps:*
  1. List the registry keys that the product reads and writes.
  2. Check the access rights of each key.
  3. Change a security setting as a normal user.
  4. Restart the product and look at the effect.
  *Example:* `Procmon filter on Registry operations; accesschk.exe -kvuqsw HKLM\Software\Vendor.`  
  *Expected:* Only administrators can change security settings. A changed user-level value does not lower protection.  
  *Refs:* cwe: CWE-732, CWE-269; desktop_top10: DA5, DA6

- [ ] **DESK-AUTHZ-004** Test admin functions of the client for vertical privilege change  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds admin functions that the server allows for normal users.  
  *Steps:*
  1. Log in as a normal user and as an admin.
  2. Record the API calls for admin functions.
  3. Replay them with the normal user token.
  4. Show hidden menu items with a UI inspection tool.
  *Example:* `Burp Suite Autorize extension; Snoop or Inspect.exe for hidden controls.`  
  *Expected:* The server rejects admin calls from normal users. Hidden controls do not give access.  
  *Refs:* cwe: CWE-862, CWE-863; desktop_top10: DA5

- [ ] **DESK-AUTHZ-005** Check accessibility API restrictions for sensitive windows  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds sensitive views that another process can read or control through the accessibility API.  
  *Steps:*
  1. Open a view that shows passwords, tokens or personal data.
  2. Use an accessibility inspection tool to read the text of the view from another process.
  3. Try to change a field value through the accessibility API.
  4. Make sure the client marks sensitive fields as not accessible to automation, or that the OS blocks the caller.
  *Example:* `Windows: Inspect.exe or UI Automation PowerShell to read text from the password field. macOS: check the Accessibility permission list in System Settings.`  
  *Expected:* Sensitive fields do not expose their content through the accessibility API, or the OS requires the caller to have an explicit permission grant.  
  *Refs:* cwe: CWE-200, CWE-693; desktop_top10: DA3, DA5


## CODE

- [ ] **DESK-CODE-001** Check code signing of the installer, binaries and libraries  
  *Severity if fail:* Medium | *Type:* Manual, Automated  
  *Objective:* Finds unsigned or wrongly signed files.  
  *Steps:*
  1. List all executables and DLL files in the install.
  2. Check the signature of each file.
  3. Check that the certificate chain and time stamp are valid.
  4. Change one file and start the product.
  *Example:* `sigcheck.exe -u -e -s "C:\Program Files\Vendor"; Get-AuthenticodeSignature; codesign -v on macOS.`  
  *Expected:* All shipped code has a valid signature from the vendor. A changed file is rejected by the installer or loader.  
  *Refs:* cwe: CWE-494, CWE-345; cheatsheet: Software_Supply_Chain_Security_Cheat_Sheet; desktop_top10: DA8

- [ ] **DESK-CODE-002** Test for DLL search order hijacking and untrusted load paths  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds loads of libraries from folders that a user can write.  
  *Steps:*
  1. Run the product with Process Monitor.
  2. Filter on NAME NOT FOUND for DLL loads.
  3. Check the write rights of the searched folders.
  4. Place a harmless test library in a writable searched folder.
  *Example:* `Procmon filter: Result is NAME NOT FOUND and Path ends with .dll. Use a benign test DLL that writes a marker file.`  
  *Expected:* The product loads libraries from fixed trusted paths. No searched folder is writable by normal users.  
  *Refs:* cwe: CWE-426, CWE-427; cheatsheet: DotNet_Security_Cheat_Sheet; desktop_top10: DA8, DA5

- [ ] **DESK-CODE-003** Test temporary files and update steps for race conditions  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds time-of-check time-of-use gaps in file handling.  
  *Steps:*
  1. Find the temporary files and folders the product makes.
  2. Check the names and the access rights.
  3. Replace the file between check and use in a test setup.
  4. Check that the product checks the file again.
  *Example:* `Procmon file events; script that swaps a test file in a lab.`  
  *Expected:* Temporary files have random names in a private folder. The product opens each file once and keeps the handle.  
  *Refs:* cwe: CWE-367, CWE-378; desktop_top10: DA8

- [ ] **DESK-CODE-004** Check binary hardening flags and memory safety of native code  
  *Severity if fail:* Medium | *Type:* Automated, Manual  
  *Objective:* Finds missing ASLR, DEP and stack protection and unsafe functions.  
  *Steps:*
  1. List native binaries in the install.
  2. Read the hardening flags of each.
  3. Search for unsafe copy functions in the code or symbols.
  4. Send over-long input to parsers in a test lab.
  *Example:* `winchecksec; checksec --file on Linux; dumpbin /headers; fuzz parsers with a lab fuzzer.`  
  *Expected:* All native binaries use ASLR, DEP and stack protection. Parsers check lengths and fail safely on long input.  
  *Refs:* cwe: CWE-120, CWE-787, CWE-125, CWE-416; asvs: V1.4.1; desktop_top10: DA8

- [ ] **DESK-CODE-005** Check the release build for debug code and test data  
  *Severity if fail:* Low | *Type:* Manual, Code Review  
  *Objective:* Finds dead code, test accounts and debug switches in the release.  
  *Steps:*
  1. Decompile the release build.
  2. Search for debug flags, test accounts and test URLs.
  3. Look for debug symbols and verbose log switches.
  4. Start the client with a debug argument.
  *Example:* `ILSpy; strings; command line flags such as --debug or environment variables in the code.`  
  *Expected:* The release has no debug mode, test accounts or test data. Debug switches do not change security.  
  *Refs:* cwe: CWE-489, CWE-215; asvs: V13.4.2; desktop_top10: DA8

- [ ] **DESK-CODE-006** Check that critical decisions do not depend on tamper detection alone  
  *Severity if fail:* Low | *Type:* Manual  
  *Objective:* Finds license and admin checks that a debugger or hook can change.  
  *Steps:*
  1. Attach a debugger to the client in a lab.
  2. Hook the license or admin check with Frida.
  3. Change the return value.
  4. Check that the server confirms the result.
  *Example:* `Frida script that only logs and changes one boolean in a test copy.`  
  *Expected:* Critical decisions are made on the server. Hooking the client does not give paid or admin functions.  
  *Refs:* cwe: CWE-693; desktop_top10: DA8

- [ ] **DESK-CODE-007** Check driver signing for kernel-mode components  
  *Severity if fail:* High | *Type:* Manual, Config Review  
  *Objective:* Finds unsigned or test-signed kernel drivers that the product installs.  
  *Steps:*
  1. List the kernel drivers that the product installs.
  2. Read the signature of each driver file.
  3. Make sure the certificate chain leads to a trusted root and includes the EV or WHQL countersignature.
  4. Check that the system enforces driver signing with Secure Boot and HVCI where available.
  5. Replace a driver with an unsigned copy in a lab and restart the system.
  *Example:* `sigcheck.exe -i -e C:\Windows\System32\drivers\vendor*.sys; bcdedit to check testsigning and Secure Boot state; driverquery /v`  
  *Expected:* All kernel drivers have a valid signature from a trusted authority. The system rejects an unsigned or test-signed driver at load time.  
  *Refs:* cwe: CWE-494, CWE-345; desktop_top10: DA8

- [ ] **DESK-CODE-008** Check shell completion scripts for command injection  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Find CLI tools whose completion scripts source files from a user-writable directory or run attacker code.  
  *Steps:*
  1. Read the completion script the CLI ships for bash, zsh and fish.
  2. Look for source, eval or $(...) calls that read a file in a world-writable path.
  3. Write a malicious file and type the CLI name plus Tab in a new shell.
  4. Check whether the script pins the completion path to the user home.
  *Example:* `source $(which mycli-completion) ; echo 'echo pwned' > /tmp/mycli-cache ; type mycli<TAB>`  
  *Expected:* Completion scripts source only user-owned paths and do not run file content as code.  
  *Refs:* cwe: CWE-78, CWE-94; other: https://github.com/HackTricks-wiki/hacktricks/tree/master/src/linux-hardening/privilege-escalation


## COMM

- [ ] **DESK-COMM-001** Capture client traffic and find clear-text protocols  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds HTTP, FTP, Telnet, MQTT or plain database traffic.  
  *Steps:*
  1. Start Wireshark on the client interface.
  2. Use all main functions.
  3. List all protocols and ports in the capture.
  4. Look for credentials and data in clear text.
  *Example:* `Wireshark display filter !tls && !ssh; tshark -r cap.pcap -q -z conv,tcp.`  
  *Expected:* All client traffic uses TLS or another encrypted protocol. No credentials or data appear in clear text.  
  *Refs:* cwe: CWE-319; cheatsheet: Transport_Layer_Security_Cheat_Sheet; asvs: V12.3.1; wstg: WSTG-CRYP-03; desktop_top10: DA7  
  *See:* WEB-TLS-006, WEB-TLS-005

- [ ] **DESK-COMM-002** Check TLS versions and cipher suites of all client endpoints  
  *Severity if fail:* Medium | *Type:* Automated  
  *Objective:* Finds old protocol versions and weak ciphers.  
  *Steps:*
  1. List all server hosts and ports from the capture.
  2. Scan each endpoint for protocol versions and ciphers.
  3. Check the database connection for TLS.
  4. Compare with the approved list.
  *Example:* `nmap --script ssl-enum-ciphers -p 443,1433 host; testssl.sh host:port.`  
  *Expected:* All endpoints accept only TLS 1.2 and TLS 1.3 with strong ciphers.  
  *Refs:* cwe: CWE-327; cheatsheet: Transport_Layer_Security_Cheat_Sheet; asvs: V12.1.1; desktop_top10: DA7  
  *See:* WEB-TLS-001, WEB-TLS-002

- [ ] **DESK-COMM-003** Test certificate validation in the client with an untrusted certificate  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds clients that accept wrong, expired or self-signed certificates.  
  *Steps:*
  1. Route the client through a proxy with its own CA.
  2. Start the client without the CA in the trust store.
  3. Watch if the client connects.
  4. Repeat with an expired certificate and a wrong host name.
  *Example:* `Burp Suite or mitmproxy with a fresh CA; look for certificate errors in the client log.`  
  *Expected:* The client refuses all untrusted, expired and wrong-host certificates and sends no data.  
  *Refs:* cwe: CWE-295, CWE-297; cheatsheet: Pinning_Cheat_Sheet, Transport_Layer_Security_Cheat_Sheet; asvs: V12.3.2; desktop_top10: DA7  
  *See:* WEB-TLS-010

- [ ] **DESK-COMM-004** Check certificate pinning for critical hosts  
  *Severity if fail:* Medium | *Type:* Manual, Code Review  
  *Objective:* Finds high-risk clients without a pin for the update or API host.  
  *Steps:*
  1. Find the hosts that carry updates and credentials.
  2. Look in the code for pin checks or custom validation callbacks.
  3. Install a trusted proxy CA and try to read the traffic.
  4. Make sure no callback returns true for all.
  *Example:* `ILSpy search for ServerCertificateValidationCallback that returns true; Electron setCertificateVerifyProc.`  
  *Expected:* The client pins keys for critical hosts or validates the full chain. No callback accepts every certificate.  
  *Refs:* cwe: CWE-295; cheatsheet: Pinning_Cheat_Sheet; desktop_top10: DA7

- [ ] **DESK-COMM-005** Check database connections for encryption and least privilege  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds clients that use a shared database account over a plain channel.  
  *Steps:*
  1. Find the connection string in the config or code.
  2. Capture the database traffic.
  3. Look for TLS in the handshake.
  4. Check the rights of the database account.
  *Example:* `Wireshark on port 1433, 3306 or 5432; SQL: SELECT * FROM fn_my_permissions(NULL,NULL).`  
  *Expected:* The connection uses TLS. Each user or the service has an account with the least rights. The client holds no admin database account.  
  *Refs:* cwe: CWE-319, CWE-250; asvs: V13.2.2; desktop_top10: DA7, DA3, DA5

- [ ] **DESK-COMM-006** Test CLI subprocess environment for secret leak  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Find CLI tools that spawn hooks or plugins and pass the parent environment without filtering.  
  *Steps:*
  1. Set a known secret in MYCLI_TOKEN and run the CLI.
  2. Trigger a hook that runs a shell script that prints env to a log.
  3. Read the log for the secret.
  4. Check the CLI documentation for an allowlist of env passed to subprocesses.
  *Example:* `export MYCLI_TOKEN=s3cr3t ; mycli run --hook=/tmp/dump.sh ; cat /tmp/env.log`  
  *Expected:* Subprocesses get only an allowlisted env, and secrets are redacted in logs.  
  *Refs:* cwe: CWE-526, CWE-209; attack: T1552.007; other: https://github.com/HackTricks-wiki/hacktricks/tree/master/src/linux-hardening/privilege-escalation


## CONF

- [ ] **DESK-CONF-001** Check named pipes, local ports and IPC for access control  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds local interfaces that any user or any host can use.  
  *Steps:*
  1. List named pipes, sockets and listening ports of the product.
  2. Check the access rights of each pipe.
  3. Check the bind address of each port.
  4. Send a request as another local user.
  *Example:* `pipelist.exe; accesschk.exe \pipe\name; netstat -ano; nmap -p- from a second host.`  
  *Expected:* IPC objects allow only the needed accounts. Local services bind to loopback and need authentication.  
  *Refs:* cwe: CWE-732, CWE-306; cheatsheet: Attack_Surface_Analysis_Cheat_Sheet; desktop_top10: DA6

- [ ] **DESK-CONF-002** Check Windows services for unquoted paths and weak folder rights  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds services that a user can hijack through the service path.  
  *Steps:*
  1. List the services that the product installs.
  2. Read the image path of each service.
  3. Look for spaces in unquoted paths.
  4. Check the write rights of each parent folder.
  *Example:* `wmic service get name,pathname; sc qc; icacls on each folder in the path.`  
  *Expected:* Service paths are quoted. No folder in the path is writable by normal users.  
  *Refs:* cwe: CWE-428, CWE-732; desktop_top10: DA6, DA5

- [ ] **DESK-CONF-003** Check file open and import functions for type and content checks  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds file handlers that accept any file or parse unsafe content.  
  *Steps:*
  1. List the file types the client opens or imports.
  2. Open files with a wrong type and a wrong content.
  3. Open files with an odd size and a long name.
  4. Watch the client for crashes and file writes.
  *Example:* `Procmon; WinDbg crash notes; test file set with a changed header.`  
  *Expected:* The client checks file type and content before it parses the file. Bad files give a clear error and no crash.  
  *Refs:* cwe: CWE-120; desktop_top10: DA6, DA8

- [ ] **DESK-CONF-004** Check back-end services of the client for default credentials  
  *Severity if fail:* High | *Type:* Manual, Config Review  
  *Objective:* Finds databases, queues and directory services with default accounts.  
  *Steps:*
  1. List the back-end services that the client uses.
  2. Read the connection settings in the config.
  3. Try the vendor default account on a test instance.
  4. Check the network rules around each service.
  *Example:* `Look in the config for sa, root and admin accounts; nmap -sV on the service host.`  
  *Expected:* Back-end services have no default accounts and allow access only from the client network.  
  *Refs:* cwe: CWE-1392, CWE-1188; asvs: V13.2.3; desktop_top10: DA6

- [ ] **DESK-CONF-005** Check local-only features for exposure over the network  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds services meant for the same machine that listen on all interfaces.  
  *Steps:*
  1. List all listening sockets of the product.
  2. Read the local address of each.
  3. Connect from a second host.
  4. Check the firewall rules that the installer adds.
  *Example:* `netstat -ano | findstr LISTENING; Test-NetConnection from another host.`  
  *Expected:* Local-only features bind to 127.0.0.1. The installer adds no inbound allow rule for them.  
  *Refs:* cwe: CWE-1188; desktop_top10: DA6

- [ ] **DESK-CONF-006** Check the auto-update mechanism for signature and TLS  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds update channels that an attacker on the network can hijack to run code.  
  *Steps:*
  1. Start the product and trigger an update check.
  2. Capture the update traffic with a proxy.
  3. Make sure the download uses TLS with certificate validation.
  4. Replace the update package with a changed copy in a lab proxy.
  5. Make sure the client rejects the changed package.
  6. Check that the signature key is not in the client binary.
  *Example:* `mitmproxy to intercept the update URL; replace the binary and resign with a test key; Procmon for file writes during the update.`  
  *Expected:* The client downloads updates over TLS and checks a code signature before it runs the update. A changed package is rejected.  
  *Refs:* cwe: CWE-494, CWE-295, CWE-345; desktop_top10: DA8, DA7

- [ ] **DESK-CONF-007** Check COM and DCOM objects for access control  
  *Severity if fail:* High | *Type:* Manual, Config Review  
  *Objective:* Finds COM objects that any user or remote host can call to run code or read data.  
  *Steps:*
  1. List the COM classes the product registers in HKCR\CLSID and HKLM\Software\Classes\CLSID.
  2. Read the launch and access permissions of each object with dcomcnfg or the registry.
  3. Check for objects that allow remote activation.
  4. Call each object from a low-privilege user in a lab.
  5. Make sure the object rejects the call or runs with the caller rights.
  *Example:* `OleViewDotNet to list COM objects; dcomcnfg to read DCOM launch and access permissions; PowerShell [System.Activator]::CreateInstance to test activation.`  
  *Expected:* COM objects allow activation only by the needed accounts. No object allows remote activation without authentication. DCOM access and launch rights are set to named groups.  
  *Refs:* cwe: CWE-732, CWE-306; desktop_top10: DA6, DA5


## CRYPTO

- [ ] **DESK-CRYPTO-001** Find weak or custom cryptography in the client  
  *Severity if fail:* Medium | *Type:* Code Review, Manual  
  *Objective:* Finds weak algorithms, weak modes and home-made crypto code.  
  *Steps:*
  1. Search the code for MD5, SHA1, DES, RC4, ECB and custom cipher classes.
  2. List the calls to the crypto library.
  3. Check the algorithm, key size and mode for each use.
  4. Check that passwords use a password hashing function.
  *Example:* `ILSpy search; grep for MD5, SHA1, DES and ECB; keyword list from WSTG-CRYP-04.`  
  *Expected:* The client uses approved algorithms and modes and a maintained library. It uses no custom algorithm.  
  *Refs:* cwe: CWE-327, CWE-326; cheatsheet: Cryptographic_Storage_Cheat_Sheet, Key_Management_Cheat_Sheet; asvs: V11.4.1; wstg: WSTG-CRYP-04; desktop_top10: DA4  
  *See:* WEB-CRYPTO-009, WEB-CRYPTO-012

- [ ] **DESK-CRYPTO-002** Check that keys and salts are unique per installation  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds keys, IVs and salts that are the same on every install.  
  *Steps:*
  1. Install the client on two clean systems.
  2. Compare the key files, key values and salts.
  3. Find the code that makes keys and IVs.
  4. Check the random source.
  *Example:* `Binary diff of the two profile folders; ILSpy review for System.Random use.`  
  *Expected:* Each install has its own keys from a secure random source. The client never reuses an IV or nonce with one key.  
  *Refs:* cwe: CWE-321, CWE-330, CWE-338, CWE-1204; cheatsheet: Cryptographic_Storage_Cheat_Sheet; asvs: V11.5.1; desktop_top10: DA4, DA3  
  *See:* WEB-CRYPTO-014

- [ ] **DESK-CRYPTO-003** Check key storage in the OS key store  
  *Severity if fail:* High | *Type:* Code Review, Manual  
  *Objective:* Finds keys stored in clear form or in files next to the data.  
  *Steps:*
  1. Find where the client keeps its keys.
  2. Check if it uses DPAPI, the OS credential store or a hardware module.
  3. Check the DPAPI scope, user or machine.
  4. Check if the key and the data are in separate places.
  *Example:* `ILSpy search for ProtectedData.Protect and DataProtectionScope.LocalMachine.`  
  *Expected:* Keys are in an OS key store or hardware module with user scope. Keys are not next to the data in clear form.  
  *Refs:* cwe: CWE-922, CWE-312; cheatsheet: DotNet_Security_Cheat_Sheet, Cryptographic_Storage_Cheat_Sheet, Key_Management_Cheat_Sheet; desktop_top10: DA3, DA4

- [ ] **DESK-CRYPTO-004** Check integrity protection of trusted local data  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds files and license data that a user can change without detection.  
  *Steps:*
  1. Find the local files that the client trusts.
  2. Change one value in a test copy of the file.
  3. Start the client.
  4. Check that the client detects and rejects the change.
  *Example:* `Hex editor on a test copy; compare the client behaviour with and without an HMAC.`  
  *Expected:* The client protects trusted local data with a signature or HMAC and rejects a changed file.  
  *Refs:* cwe: CWE-345, CWE-353; cheatsheet: Cryptographic_Storage_Cheat_Sheet; desktop_top10: DA4, DA8


## DATA

- [ ] **DESK-DATA-001** Search binaries and config files for hard-coded secrets  
  *Severity if fail:* High | *Type:* Automated, Manual  
  *Objective:* Finds keys, passwords and connection strings inside the installer and files.  
  *Steps:*
  1. Install the client in a clean virtual machine.
  2. Run strings and a secret scanner over all installed files.
  3. Decompile managed code and search for keys and connection strings.
  4. Test each found value for use.
  *Example:* `strings -n 8 app.dll | grep -iE "pass|key|secret|conn"; gitleaks or trufflehog directory scan; ILSpy.`  
  *Expected:* No secret is in any binary, config or resource. Each install gets its own credentials from a secret store.  
  *Refs:* cwe: CWE-798, CWE-321, CWE-259; cheatsheet: Secrets_Management_Cheat_Sheet, Key_Management_Cheat_Sheet; asvs: V13.3.1; desktop_top10: DA3, DA8  
  *See:* WEB-CRYPTO-018

- [ ] **DESK-DATA-002** Check data at rest for clear text and weak access rights  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds databases, caches and temporary files that hold sensitive data in clear form.  
  *Steps:*
  1. Use the client with test data in each feature.
  2. Watch file and registry writes with Procmon.
  3. Open each written file and look for the test data.
  4. Check the file permissions and the temporary folders.
  *Example:* `Procmon filter Operation is WriteFile; icacls on the data folder; sqlite3 .dump on local databases.`  
  *Expected:* Sensitive data is encrypted with a key that is not in the files. Only the user and the app can read the files.  
  *Refs:* cwe: CWE-312, CWE-922, CWE-378; cheatsheet: Cryptographic_Storage_Cheat_Sheet, DotNet_Security_Cheat_Sheet; desktop_top10: DA3, DA5  
  *See:* WEB-DATA-013

- [ ] **DESK-DATA-003** Check process memory after logout for sensitive data  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds secrets and personal data that stay in memory after the session ends.  
  *Steps:*
  1. Log in and open sensitive records.
  2. Log out or lock the client.
  3. Make a memory dump of the client process.
  4. Search the dump for the test values and tokens.
  *Example:* `procdump -ma app.exe dump.dmp; strings -el dump.dmp | grep -i testvalue; Frida memory scan on a lab host.`  
  *Expected:* Secrets and sensitive records are cleared after use or logout. The dump does not hold them in readable form.  
  *Refs:* cwe: CWE-312; cheatsheet: Secrets_Management_Cheat_Sheet, Key_Management_Cheat_Sheet; desktop_top10: DA3

- [ ] **DESK-DATA-004** Check logs, crash dumps and debug output for sensitive data  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds tokens, passwords and personal data in logs and dumps.  
  *Steps:*
  1. Use all main functions with default logging.
  2. Cause an error and a crash.
  3. Search log files, dump files and the event log for test values.
  4. Check the folders and access rights.
  *Example:* `Search the client log folder for password and token strings; Windows Event Viewer; Windows Error Reporting dump folder.`  
  *Expected:* Logs and dumps hold no secrets or personal data. Debug output is off in the release.  
  *Refs:* cwe: CWE-532, CWE-215, CWE-489; cheatsheet: Logging_Cheat_Sheet; asvs: V16.2.5, V13.4.2; desktop_top10: DA3, DA10  
  *See:* WEB-LOG-006

- [ ] **DESK-DATA-005** Check clipboard and recent-file lists for leaks  
  *Severity if fail:* Low | *Type:* Manual  
  *Objective:* Finds sensitive data that the client copies to shared OS areas.  
  *Steps:*
  1. Copy a sensitive field in the client.
  2. Read the clipboard and the clipboard history.
  3. Look at the recent-file lists and the thumbnails.
  4. Look at the task switcher preview.
  *Example:* `Windows clipboard history (Win+V); Get-Clipboard in PowerShell; recent items folder.`  
  *Expected:* The client clears or limits clipboard data for secrets. Sensitive views are hidden in previews where the OS allows it.  
  *Refs:* desktop_top10: DA3

- [ ] **DESK-DATA-006** Check clipboard isolation for sensitive data fields  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds sensitive values that stay in the shared clipboard or clipboard history after the user leaves the field.  
  *Steps:*
  1. Copy a password, token or key from a sensitive field in the client.
  2. Open the OS clipboard history.
  3. Switch to another application and paste.
  4. Wait 30 seconds and read the clipboard again.
  5. Make sure the client clears the clipboard after a short time or on field exit.
  *Example:* `Windows: Win+V to open clipboard history after a copy from the password field. macOS: pbpaste in Terminal. Check if the value persists.`  
  *Expected:* The client clears the clipboard within a short time after the copy. The clipboard history does not keep the sensitive value.  
  *Refs:* cwe: CWE-200, CWE-312; desktop_top10: DA3

- [ ] **DESK-DATA-007** Check screen-capture protection for sensitive views  
  *Severity if fail:* Low | *Type:* Manual  
  *Objective:* Finds sensitive screens that a screen-capture tool or the task switcher can record.  
  *Steps:*
  1. Open a view that shows secrets, keys or personal data.
  2. Take a screenshot with the OS tool.
  3. Use a screen-recording tool on the same view.
  4. Switch to another window and look at the task-switcher preview.
  5. Make sure the client hides or blanks sensitive views in these cases.
  *Example:* `Windows: PrintScreen and Win+Tab preview. macOS: Cmd+Shift+3 and Mission Control. Check if the sensitive view is captured or blanked.`  
  *Expected:* Sensitive views are blanked or hidden in screenshots, screen recordings and task-switcher previews where the OS allows it.  
  *Refs:* cwe: CWE-200; desktop_top10: DA3

- [ ] **DESK-DATA-008** Check CLI config file permissions and secret storage  
  *Severity if fail:* Medium | *Type:* Config Review  
  *Objective:* Find CLI config files that hold tokens with world-readable permissions or without OS keychain use.  
  *Steps:*
  1. List config files the CLI reads and record the mode and owner of each.
  2. Grep the files for token, password, api_key and secret patterns.
  3. Check whether the CLI supports a keychain backend such as macOS Keychain or GNOME Keyring.
  4. Try to load the CLI as another user and record access failures.
  *Example:* `ls -la ~/.mycli/config ; stat -c '%a %U' ~/.mycli/credentials`  
  *Expected:* Config holding secrets is mode 0600 owned by the user, or the CLI stores tokens in the OS keychain.  
  *Refs:* cwe: CWE-276, CWE-312; attack: T1552.001; other: https://github.com/HackTricks-wiki/hacktricks/tree/master/src/linux-hardening/privilege-escalation


## DEP

- [ ] **DESK-DEP-001** Build a component inventory and find known vulnerable versions  
  *Severity if fail:* High | *Type:* Automated  
  *Objective:* Finds outdated libraries, runtimes and frameworks.  
  *Steps:*
  1. List all libraries, runtimes and frameworks in the install.
  2. Make a software bill of materials.
  3. Check each version against vulnerability databases.
  4. Include transitive dependencies.
  *Example:* `syft dir:. -o cyclonedx-json; grype sbom:./sbom.json; dependency-check; NVD search.`  
  *Expected:* The inventory is complete. No component has a known high or critical vulnerability without a fix plan.  
  *Refs:* cwe: CWE-1395, CWE-1104; cheatsheet: Vulnerable_Dependency_Management_Cheat_Sheet, Dependency_Graph_SBOM_Cheat_Sheet; asvs: V15.1.2; desktop_top10: DA9  
  *See:* WEB-DEP-002, WEB-DEP-003

- [ ] **DESK-DEP-002** Check bundled Electron, Chromium and runtime versions  
  *Severity if fail:* Medium | *Type:* Automated, Manual  
  *Objective:* Finds bundled engines that miss security fixes.  
  *Steps:*
  1. Find the bundled runtime and web engine versions.
  2. Compare them with the current supported versions.
  3. Check the update process for engines.
  4. Look for unsupported components.
  *Example:* `About dialog; package.json; file properties of the runtime DLLs.`  
  *Expected:* Bundled engines and runtimes are supported versions with current patches.  
  *Refs:* cwe: CWE-1104, CWE-1395; cheatsheet: Vulnerable_Dependency_Management_Cheat_Sheet; desktop_top10: DA9

- [ ] **DESK-DEP-003** Test the update mechanism for signed packages on a secure channel  
  *Severity if fail:* Critical | *Type:* Manual  
  *Objective:* Finds updates that a network attacker can replace.  
  *Steps:*
  1. Find the update URL and the update file format.
  2. Capture an update check.
  3. Check that the channel uses TLS with certificate checks.
  4. Serve a changed package from a lab server and look at the result.
  *Example:* `mitmproxy in a lab; look for a signature check in the code before install.`  
  *Expected:* The client installs only packages with a valid vendor signature. A changed package is rejected.  
  *Refs:* cwe: CWE-494, CWE-347; cheatsheet: Software_Supply_Chain_Security_Cheat_Sheet; desktop_top10: DA9, DA8  
  *See:* WEB-DEP-005

- [ ] **DESK-DEP-004** Review the supported platforms and the patch policy of the vendor  
  *Severity if fail:* Low | *Type:* Config Review  
  *Objective:* Finds clients that need an unsupported OS or old runtime.  
  *Steps:*
  1. Read the system requirements.
  2. Find any OS or runtime that is out of support.
  3. Ask for the patch time frames.
  4. Look for an end-of-support notice for the product.
  *Example:* `Document review: support matrix and patch policy.`  
  *Expected:* The product runs on supported platforms. A patch policy with time frames exists.  
  *Refs:* cwe: CWE-1104; cheatsheet: Vulnerable_Dependency_Management_Cheat_Sheet; desktop_top10: DA9  
  *See:* WEB-DEP-001

- [ ] **DESK-DEP-005** Check CLI update channel for signed artifacts and pin  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Find CLI tools whose self-update downloads binaries over HTTP or without a pinned signing key.  
  *Steps:*
  1. Run the self-update with a proxy and record the update URL and signature check.
  2. Replace the update binary with an unsigned copy and read the CLI reaction.
  3. Check that the update URL uses TLS and pins a certificate or a signing key.
  4. Audit the lockfile or manifest for the pinned release hash.
  *Example:* `mitmproxy -p 8080 ; mycli self-update ; check Authorization and Signature headers`  
  *Expected:* Self-update runs over TLS, refuses unsigned binaries, and pins a signing key or a release hash.  
  *Refs:* cwe: CWE-494, CWE-347; attack: T1195.002; other: https://github.com/HackTricks-wiki/hacktricks/tree/master/src/linux-hardening/privilege-escalation


## ELECTRON

- [ ] **DESK-ELECTRON-001** Check that nodeIntegration is disabled in every renderer  
  *Severity if fail:* Critical | *Type:* Manual, Code Review  
  *Objective:* Finds renderer windows that expose Node APIs to loaded content, including remote content.  
  *Steps:*
  1. Grep the main process code for BrowserWindow and BrowserView webPreferences.
  2. List the nodeIntegration, nodeIntegrationInWorker and nodeIntegrationInSubFrames values for each window.
  3. Load a test page and read process.type and typeof require in the renderer console.
  4. Confirm that remote content cannot create a window with nodeIntegration on.
  *Example:* `grep -rn "nodeIntegration\|BrowserWindow\|webPreferences" src/; npx @doyensec/electronegativity -i app/`  
  *Expected:* nodeIntegration and its variants are false in every window. Remote content cannot override the setting.  
  *Refs:* desktop_top10: DA6; cwe: CWE-668, CWE-829; other: Electron Security tutorial, Checklist 2

- [ ] **DESK-ELECTRON-002** Check that contextIsolation is enabled  
  *Severity if fail:* Critical | *Type:* Manual, Code Review  
  *Objective:* Finds preload scripts that share a JavaScript context with the page and let the page reach preload globals.  
  *Steps:*
  1. Read webPreferences for each window and confirm contextIsolation is true.
  2. Read every preload script and confirm the use of contextBridge.exposeInMainWorld.
  3. From the renderer console, try to reach preload variables and Node globals through window.
  *Example:* `grep -rn "contextIsolation\|contextBridge" src/; chrome devtools -> typeof require; typeof process`  
  *Expected:* Every window has contextIsolation on. Preload exposes only a vetted API through contextBridge.  
  *Refs:* desktop_top10: DA6; cwe: CWE-668; other: Electron Security tutorial, Checklist 3

- [ ] **DESK-ELECTRON-003** Check that the Chromium sandbox is on and webSecurity stays on  
  *Severity if fail:* Critical | *Type:* Manual, Code Review  
  *Objective:* Finds renderers that run without the sandbox or with webSecurity off, which drops the same-origin policy.  
  *Steps:*
  1. Read webPreferences for sandbox and webSecurity on each window.
  2. Read command-line switches for --no-sandbox and disable-web-security.
  3. Confirm that the built installer does not pass these switches.
  *Example:* `grep -rn "sandbox\|webSecurity\|no-sandbox\|disable-web-security" src/; strings <installer> | grep -i no-sandbox`  
  *Expected:* sandbox is true and webSecurity is true on every window. No switch disables the sandbox or SOP.  
  *Refs:* desktop_top10: DA6; cwe: CWE-693; other: Electron Security tutorial, Checklist 4 and 5

- [ ] **DESK-ELECTRON-004** Check preload script surface and IPC channel schema validation  
  *Severity if fail:* High | *Type:* Manual, Code Review  
  *Objective:* Finds preload APIs that forward raw ipcRenderer or run arbitrary main-process code on renderer request.  
  *Steps:*
  1. Read every contextBridge.exposeInMainWorld call and list the exported functions.
  2. For each ipcMain.handle and ipcMain.on handler, list the channels and the input schema.
  3. Confirm each handler validates the sender frame with event.senderFrame and the input with a schema.
  4. Send a crafted IPC message from a compromised renderer and make sure the handler rejects it.
  *Example:* `grep -rn "exposeInMainWorld\|ipcMain.handle\|ipcMain.on\|senderFrame" src/; node -e "require('electron').ipcRenderer.invoke('<ch>', {...})"`  
  *Expected:* Preload exports a narrow API. Each IPC channel validates sender and input. Unknown channels are not handled.  
  *Refs:* desktop_top10: DA6, DA7; cwe: CWE-20, CWE-862; other: Electron Security tutorial, Checklist 15

- [ ] **DESK-ELECTRON-005** Check navigation and new-window handlers against an allowlist  
  *Severity if fail:* High | *Type:* Manual, Code Review  
  *Objective:* Finds apps that open any URL in a new window or that let the renderer navigate to a chosen origin.  
  *Steps:*
  1. Grep for setWindowOpenHandler, will-navigate and new-window listeners.
  2. Confirm the handlers check the target URL against an allowlist of origins.
  3. Try to open an external URL from a loaded page and look for a new window or in-app navigation.
  *Example:* `grep -rn "setWindowOpenHandler\|will-navigate\|new-window" src/; chrome devtools -> window.open("https://evil.example")`  
  *Expected:* Navigation and new windows are allowed only to known origins. Unknown URLs are rejected or opened in the user shell.  
  *Refs:* desktop_top10: DA6; cwe: CWE-601; other: Electron Security tutorial, Checklist 12 and 13

- [ ] **DESK-ELECTRON-006** Check auto-updater signature verification and update server pinning  
  *Severity if fail:* Critical | *Type:* Manual, Code Review  
  *Objective:* Finds update flows that trust the server's bytes without checking a signature or the update URL.  
  *Steps:*
  1. Read the autoUpdater or electron-updater configuration.
  2. Confirm the feed URL is HTTPS and pinned to a vendor domain.
  3. Confirm every artifact has a code signature and that the updater refuses an unsigned or wrongly signed build.
  4. Serve a crafted update from a test server and make sure the updater rejects it.
  *Example:* `grep -rn "autoUpdater\|electron-updater\|setFeedURL" src/; mitmproxy to swap the update manifest; sigcheck.exe on the downloaded setup`  
  *Expected:* Updates come from a pinned HTTPS URL and are rejected unless signed by the vendor certificate.  
  *Refs:* desktop_top10: DA8; cwe: CWE-494, CWE-345; cheatsheet: Software_Supply_Chain_Security_Cheat_Sheet; other: Electron Security tutorial, Checklist 16

- [ ] **DESK-ELECTRON-007** Check that the remote module and insecure webview options are removed  
  *Severity if fail:* High | *Type:* Manual, Code Review  
  *Objective:* Finds legacy use of the remote module, webview tag or enableRemoteModule that leaks main-process objects to renderers.  
  *Steps:*
  1. Grep for @electron/remote, remote.require, enableRemoteModule and webview tags.
  2. Confirm the remote module is not used, or is restricted with a strict allowlist and contextIsolation.
  3. For every webview tag, confirm webpreferences, allowpopups and partition values.
  *Example:* `grep -rn "@electron/remote\|remote.require\|enableRemoteModule\|<webview" src/`  
  *Expected:* No remote module in production code. Webview tags are gone or tightly configured. Legacy APIs are not called.  
  *Refs:* desktop_top10: DA6; cwe: CWE-668; other: Electron Security tutorial, Checklist 14


## INJ

- [ ] **DESK-INJ-001** Test client input fields for SQL injection  
  *Severity if fail:* High | *Type:* Manual, Automated  
  *Objective:* Finds queries that the client builds from user input.  
  *Steps:*
  1. List all input fields and file imports that reach a database.
  2. Capture the database traffic or turn on the query log.
  3. Send a single quote and a boolean test value in each field.
  4. Compare the query text with the input.
  *Example:* `Procmon or Wireshark on the database port; database general query log; sqlmap only against in-scope back ends.`  
  *Expected:* The client uses parameterized queries. Special characters in input never change the query structure.  
  *Refs:* cwe: CWE-89; cheatsheet: DotNet_Security_Cheat_Sheet; asvs: V1.2.5; desktop_top10: DA1

- [ ] **DESK-INJ-002** Find OS command execution that uses user input  
  *Severity if fail:* Critical | *Type:* Code Review, Manual  
  *Objective:* Finds calls to a shell or a process with input that the user controls.  
  *Steps:*
  1. Search the code or decompiled code for process start calls.
  2. Trace each call to its input source.
  3. Send shell separators in the matching fields on a test system.
  4. Watch child processes with Process Monitor.
  *Example:* `ILSpy or dnSpy: search for Process.Start and ProcessStartInfo; Procmon filter on Process Create.`  
  *Expected:* The client starts programs with a fixed path and separate arguments. No user value reaches a command interpreter.  
  *Refs:* cwe: CWE-78, CWE-77; cheatsheet: OS_Command_Injection_Defense_Cheat_Sheet, DotNet_Security_Cheat_Sheet; asvs: V1.2.5; desktop_top10: DA1

- [ ] **DESK-INJ-003** Check XML and import file parsers for external entities  
  *Severity if fail:* High | *Type:* Manual, Code Review  
  *Objective:* Finds parsers that resolve external entities in untrusted files.  
  *Steps:*
  1. List the file types and XML settings that the client reads.
  2. Search the code for the parser settings.
  3. Open a test file with an external entity that points to a canary file.
  4. Look for an outbound request or a file read.
  *Example:* `Canary file with a unique string; Procmon to watch file reads by the client process.`  
  *Expected:* The parser turns off DTD and external entity resolution. Untrusted files cause an error and no file or network access.  
  *Refs:* cwe: CWE-611; cheatsheet: XML_External_Entity_Prevention_Cheat_Sheet, DotNet_Security_Cheat_Sheet; desktop_top10: DA1, DA6

- [ ] **DESK-INJ-004** Check embedded HTML views for script injection  
  *Severity if fail:* High | *Type:* Manual, Code Review  
  *Objective:* Finds web views and mail views that run script from untrusted content.  
  *Steps:*
  1. Find the components that render HTML.
  2. Load content with a harmless script marker in a test record.
  3. Check if the marker runs.
  4. Read the web view settings for script and file access.
  *Example:* `Marker that only changes the page title; Electron or WebView2 settings review for nodeIntegration and contextIsolation.`  
  *Expected:* Untrusted HTML is encoded or sanitized. The view runs no script and has no access to local files or system APIs.  
  *Refs:* cwe: CWE-79; cheatsheet: DotNet_Security_Cheat_Sheet, JavaScript_and_TypeScript_Security_Cheat_Sheet; desktop_top10: DA1

- [ ] **DESK-INJ-005** Check deserialization of files, messages and update data  
  *Severity if fail:* Critical | *Type:* Code Review, Manual  
  *Objective:* Finds unsafe serializers that read data an attacker can change.  
  *Steps:*
  1. Search the code for BinaryFormatter, ObjectInputStream and type name settings.
  2. Find the data source of each call.
  3. Look for serialized blobs in files and traffic.
  4. Check the type allowlist or the signature check.
  *Example:* `ILSpy search for BinaryFormatter and TypeNameHandling; look for the Base64 prefix AAEAAAD///// in saved files.`  
  *Expected:* The client uses a data-only format such as JSON. It does not read objects whose type comes from the data stream.  
  *Refs:* cwe: CWE-502; cheatsheet: Deserialization_Cheat_Sheet, DotNet_Security_Cheat_Sheet, Java_Security_Cheat_Sheet; asvs: V1.5.2; desktop_top10: DA1, DA8  
  *See:* WEB-DEP-006


## LOG

- [ ] **DESK-LOG-001** Check that security events are logged with who, when, where and what  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds missing audit logs for login, access denial and admin actions.  
  *Steps:*
  1. List the security events of the product.
  2. Cause a failed login, a denied action and a config change.
  3. Find the log entries.
  4. Check each entry for user, time, source and action.
  *Example:* `Windows Event Viewer; client log folder; event list from the Logging Cheat Sheet.`  
  *Expected:* Each security event creates a log entry with user, time, source and action.  
  *Refs:* cwe: CWE-778; cheatsheet: Logging_Cheat_Sheet; asvs: V16.2.1, V16.3.1, V16.3.2; desktop_top10: DA10  
  *See:* WEB-LOG-007, WEB-LOG-002

- [ ] **DESK-LOG-002** Check access rights on log files and the audit trail  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds logs that normal users can read or change.  
  *Steps:*
  1. Find the log folders and files.
  2. Read the access rights.
  3. Try to edit and delete a log entry as a normal user.
  4. Check for forwarding to a central system.
  *Example:* `icacls on the log folder; compare local logs with the central copy.`  
  *Expected:* Normal users cannot read or change audit logs. Logs go to a central system.  
  *Refs:* cwe: CWE-732, CWE-538; cheatsheet: Logging_Cheat_Sheet; desktop_top10: DA10, DA5  
  *See:* WEB-LOG-012, WEB-LOG-013

- [ ] **DESK-LOG-003** Test log injection through user-supplied values  
  *Severity if fail:* Low | *Type:* Manual  
  *Objective:* Finds log entries that a user can forge.  
  *Steps:*
  1. Find input values that the client writes to logs.
  2. Send a value with a line break and a made-up log entry.
  3. Open the log file.
  4. Check that the log shows the value as one encoded field.
  *Example:* `Test value: a name followed by a line break and a made-up entry text.`  
  *Expected:* Log writers encode or remove control characters. A user value cannot make a new log entry.  
  *Refs:* cwe: CWE-117; cheatsheet: Logging_Cheat_Sheet; asvs: V16.4.1; desktop_top10: DA10  
  *See:* WEB-LOG-011

- [ ] **DESK-LOG-004** Check that monitoring raises alerts for client abuse  
  *Severity if fail:* Medium | *Type:* Manual, Config Review  
  *Objective:* Finds missing detection for repeated failed logins and tamper events.  
  *Steps:*
  1. List the alert rules for the client and its back end.
  2. Make 10 failed logins in a test.
  3. Change a protected file in a test.
  4. Check that alerts reach the responders.
  *Example:* `SIEM rule list; test alert timestamps.`  
  *Expected:* Abuse events create alerts that the responders receive within the agreed time.  
  *Refs:* cwe: CWE-778; cheatsheet: Logging_Cheat_Sheet; desktop_top10: DA10  
  *See:* WEB-LOG-014

- [ ] **DESK-LOG-005** Test CLI argv for secret flag and process-list leak  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Find CLI commands that take secrets on the command line where any local user can read /proc argv.  
  *Steps:*
  1. Read the CLI help for every flag that takes a token, password or key.
  2. Run the command with a secret flag and read /proc/<pid>/cmdline from a second shell.
  3. Confirm the secret shows up in ps output and in the bash history file.
  4. Check whether the CLI supports --password-stdin or an env variable alternative.
  *Example:* `mycli login --token s3cr3t ; cat /proc/$(pgrep mycli)/cmdline`  
  *Expected:* The CLI reads secrets from stdin, env or a file, and refuses or warns on flag-based secrets.  
  *Refs:* cwe: CWE-214, CWE-200; other: https://github.com/HackTricks-wiki/hacktricks/tree/master/src/linux-hardening/privilege-escalation


## MACOS

- [ ] **DESK-MACOS-001** Check that the hardened runtime is enabled on the app bundle  
  *Severity if fail:* High | *Type:* Config Review  
  *Objective:* Finds macOS apps built without the hardened runtime, which keeps library injection and dyld tricks open.  
  *Steps:*
  1. Run codesign display on the app bundle and check the CodeDirectory flags for the runtime bit.
  2. Read the build settings and the signing script.
  3. Confirm no CI step strips the flag at re-sign time.
  *Example:* `codesign -dvv App.app 2>&1 | grep -E 'runtime|flags'`  
  *Expected:* The app ships with the hardened runtime flag set. CI does not re-sign without it.  
  *Refs:* desktop_top10: DA8; cwe: CWE-693; other: Apple Hardened Runtime reference

- [ ] **DESK-MACOS-002** Check notarization and that the notarization ticket is stapled  
  *Severity if fail:* High | *Type:* Manual, Config Review  
  *Objective:* Finds releases that users would see as untrusted when Gatekeeper calls Apple, or that fail offline.  
  *Steps:*
  1. Run spctl assess on the downloaded app.
  2. Run stapler validate on the app and the disk image.
  3. Check the CI job for a notarize and a staple step.
  *Example:* `spctl --assess -vv App.app; xcrun stapler validate App.app`  
  *Expected:* The app is notarized and the ticket is stapled. Gatekeeper accepts it online and offline.  
  *Refs:* desktop_top10: DA8; cwe: CWE-494, CWE-345; other: Apple notarization developer documentation

- [ ] **DESK-MACOS-003** Check entitlements for least privilege  
  *Severity if fail:* High | *Type:* Config Review  
  *Objective:* Finds apps that keep com.apple.security entitlements that the feature set does not need.  
  *Steps:*
  1. Dump the entitlements of the signed app.
  2. Match each entitlement to a feature the app ships.
  3. List entitlements that grant disable-library-validation, allow-unsigned-executable-memory, get-task-allow, or disable-executable-page-protection.
  4. Remove unused entitlements and re-sign.
  *Example:* `codesign -d --entitlements :- App.app`  
  *Expected:* The app holds only the entitlements it uses. No debug or protection-disabling entitlements ship to users.  
  *Refs:* desktop_top10: DA6; cwe: CWE-250; other: Apple entitlements reference

- [ ] **DESK-MACOS-004** Check App Sandbox state for sandbox-eligible apps  
  *Severity if fail:* Medium | *Type:* Config Review  
  *Objective:* Finds apps that should run in the App Sandbox but ship without it.  
  *Steps:*
  1. Check the com.apple.security.app-sandbox entitlement.
  2. List the temporary exceptions (com.apple.security.temporary-exception.*) and justify each.
  3. For Mac App Store builds, confirm the sandbox is on.
  *Example:* `codesign -d --entitlements :- App.app | grep sandbox`  
  *Expected:* The app runs in the App Sandbox. Temporary exceptions are documented and reviewed every release.  
  *Refs:* desktop_top10: DA6; cwe: CWE-250; other: Apple App Sandbox design guide

- [ ] **DESK-MACOS-005** Check library validation and disable-library-validation absence  
  *Severity if fail:* High | *Type:* Manual, Config Review  
  *Objective:* Finds apps that load unsigned or third-party-signed libraries at run time.  
  *Steps:*
  1. Confirm the hardened runtime flag enables library validation.
  2. Confirm the app does not hold com.apple.security.cs.disable-library-validation.
  3. Try to inject a dylib with DYLD_INSERT_LIBRARIES and confirm the loader rejects it.
  *Example:* `DYLD_INSERT_LIBRARIES=/tmp/evil.dylib ./App.app/Contents/MacOS/App; otool -l App | grep LC_LOAD_DYLIB`  
  *Expected:* The loader refuses unsigned or non-vendor libraries. DYLD_INSERT_LIBRARIES is ignored.  
  *Refs:* desktop_top10: DA6; cwe: CWE-427, CWE-114; other: Apple library validation reference

- [ ] **DESK-MACOS-006** Check Gatekeeper and quarantine behaviour on first launch  
  *Severity if fail:* Medium | *Type:* Manual, Config Review  
  *Objective:* Finds installers or app images that remove the quarantine attribute, which skips Gatekeeper.  
  *Steps:*
  1. Download the official distribution and check for the com.apple.quarantine attribute.
  2. Check install scripts for xattr -d com.apple.quarantine usage.
  3. Launch the app on a clean account and record the Gatekeeper dialog.
  *Example:* `xattr -l App.app; grep -r "com.apple.quarantine" installer/`  
  *Expected:* The quarantine attribute stays on the downloaded bundle. Gatekeeper checks the signature and notarization on first launch.  
  *Refs:* desktop_top10: DA8; cwe: CWE-345; other: Apple Gatekeeper reference


## WIN

- [ ] **DESK-WIN-001** Check that the app runs with AppContainer or low integrity when possible  
  *Severity if fail:* Medium | *Type:* Manual, Config Review  
  *Objective:* Finds Windows apps that run at medium integrity when a sandbox would fit.  
  *Steps:*
  1. Open Process Explorer on the running app and read the Integrity Level column.
  2. For packaged apps, read the manifest for appcontainer capabilities.
  3. For legacy apps, check if the main process creates child processes at low integrity for parsing untrusted content.
  *Example:* `Process Explorer -> Process -> Properties -> Security; Get-AppxPackage <name> | select Capabilities`  
  *Expected:* The process runs in AppContainer or low integrity. Parsers for untrusted content run in a lower-privilege child.  
  *Refs:* desktop_top10: DA6; cwe: CWE-250; other: Microsoft AppContainer isolation documentation

- [ ] **DESK-WIN-002** Check MOTW handling and SmartScreen reputation  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds installers that strip the Mark-of-the-Web, which skips SmartScreen on first run.  
  *Steps:*
  1. Download the installer from a browser and confirm the Zone.Identifier stream exists.
  2. Install the app and confirm the MOTW stays until the user runs it.
  3. Record the SmartScreen prompt on a fresh user.
  *Example:* `Get-Item .\setup.exe -Stream Zone.Identifier; sigcheck.exe -q -mp setup.exe`  
  *Expected:* The installer keeps the MOTW. SmartScreen shows a known-publisher prompt rather than a warning.  
  *Refs:* desktop_top10: DA8; cwe: CWE-345; other: Microsoft Mark-of-the-Web and SmartScreen reference

- [ ] **DESK-WIN-003** Check Authenticode signature, timestamp and EV certificate use  
  *Severity if fail:* High | *Type:* Automated, Config Review  
  *Objective:* Finds unsigned or expired-timestamp binaries that break trust or future install.  
  *Steps:*
  1. Run sigcheck.exe on every shipped binary and DLL.
  2. Check the signature algorithm, the chain and the counter-signature timestamp.
  3. Confirm the vendor uses a current code-signing certificate and, where needed, an EV certificate.
  *Example:* `sigcheck.exe -u -e -s "C:\Program Files\Vendor"; Get-AuthenticodeSignature .\setup.exe | fl *`  
  *Expected:* Every binary is signed with a valid certificate and a timestamp. No binary ships with a broken or missing signature.  
  *Refs:* desktop_top10: DA8; cwe: CWE-345, CWE-494; cheatsheet: Software_Supply_Chain_Security_Cheat_Sheet; other: Microsoft Authenticode reference

- [ ] **DESK-WIN-004** Check safe DLL search path and absence of side-by-side hijack paths  
  *Severity if fail:* High | *Type:* Manual, Code Review  
  *Objective:* Finds apps that load DLLs from writable or user-controlled locations.  
  *Steps:*
  1. Run a DLL search with Process Monitor and record the paths probed for each DLL.
  2. Check for calls to SetDllDirectory, LoadLibrary with a bare name, and the SafeDllSearchMode registry value.
  3. Check manifest for safe search behaviour and for application-local manifests that force a side-by-side version.
  *Example:* `Procmon -> Filter -> Result is NAME NOT FOUND, Path ends with .dll; dumpbin /headers app.exe | findstr Safe`  
  *Expected:* DLLs load only from protected directories. No current-directory or user-writable path appears in the search.  
  *Refs:* desktop_top10: DA6; cwe: CWE-427, CWE-114; other: Microsoft Dynamic-Link Library Security reference

- [ ] **DESK-WIN-005** Check mitigation policy flags (CFG, CET, ASLR, DEP, ACG)  
  *Severity if fail:* High | *Type:* Automated, Config Review  
  *Objective:* Finds binaries built without current exploit mitigations.  
  *Steps:*
  1. Run WinCheckSec or BinSkim against every binary.
  2. Confirm each of /GUARD:CF, /CETCOMPAT, /DYNAMICBASE, /HIGHENTROPYVA, /NXCOMPAT and ACG is set.
  3. For the running process, read ProcessMitigationPolicy for the same flags.
  *Example:* `BinSkim.exe analyze "C:\Program Files\Vendor\*.exe,*.dll"; Get-ProcessMitigation -Id <pid>`  
  *Expected:* Every binary and the running process use the current set of mitigations. No shipped binary turns a mitigation off.  
  *Refs:* desktop_top10: DA6; cwe: CWE-693; other: Microsoft Exploit Protection and Process Mitigation Policies

- [ ] **DESK-WIN-006** Check the app manifest for Smart App Control compatibility  
  *Severity if fail:* Medium | *Type:* Manual, Config Review  
  *Objective:* Finds manifests that block Smart App Control from allowing the app without a prompt.  
  *Steps:*
  1. Read the signed MSIX or application manifest.
  2. Confirm the signature and timestamp are valid and the publisher is on the Microsoft reputation list.
  3. Run the app on a machine with Smart App Control enabled and record the behaviour.
  *Example:* `Get-AppLockerFileInformation .\setup.exe | Test-AppLockerPolicy; Check Settings -> Privacy and security -> Smart App Control`  
  *Expected:* Smart App Control accepts the signed app or returns a known-publisher result. The manifest does not drop required fields.  
  *Refs:* desktop_top10: DA8; cwe: CWE-345; other: Microsoft Smart App Control documentation
