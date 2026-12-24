---
layout: single
title: DarkCloud - Malware
excerpt: "DarkCloud first appeared around 2022 as just another infostealer in an already crowded market. Four years later it is still here, sold as Malware-as-a-Service and still learning new tricks. When Chrome introduced App-Bound Encryption in mid-2024 to lock down saved credentials, it should have been a serious blow to stealers like this one. Instead, DarkCloud's authors built a dedicated module to get around it. In this post, we tear DarkCloud V5.0 apart piece by piece, from its multi-stage delivery chain to the internals of its stealing engine, to find out how a commodity stealer stays effective in 2026."
date: 2026-12-24
classes: wide
header:
  teaser: /assets/images/DarkCloud/main_picture.png
  teaser_home_page: true
  icon: /assets/images/malware_icon.webp
categories:
  - DarkCloud
  - infosec
tags: 
  - Visual Basic
  - DarkCloud
  - Anti analysis techniques
  - Keylogger
  - AutoIt
---

First observed in 2022 and advertised on hacking forums by January 2023, DarkCloud did not come out of nowhere. It is widely regarded as an evolution of A310Logger, also known as BluStealer, and the link goes beyond the malware itself: the developer behind DarkCloud, "Darkcloud Coder", previously operated on Telegram under the name "BluCoder". Since then it has grown into an established Malware-as-a-Service offering, sold openly through Telegram and a public website under the guise of "surveillance software". Development has continued along the way, and the version analyzed in this post is DarkCloud v5.0.

Sold to anyone willing to pay, DarkCloud is not tied to a single group, and its campaigns are just as varied as its customers. Phishing is the common thread, but the lures and targets keep changing. In January 2025, a wave of AutoIt-based samples hit government organizations especially hard, with the United States and Brazil among the most affected countries. A few months later, attackers posing as a Spanish ski equipment vendor went after technology, legal, financial and government organizations in Spain. That summer brought fake quote requests and "proof of payment" emails, the latter aimed at financial institutions. The activity has not slowed down to a stop since: in April 2026 it was reported in phishing emails impersonating Zillow, and new samples were still being submitted to public sandboxes in December 2026.

## Technical analysis
The campaigns analyzed in this post are among the most recent ones distributing DarkCloud. All of them started with a phishing email, although other entry vectors cannot be ruled out given the malware's history. The attached archives contained one of four things: a JavaScript file, an MSI installer, a PowerShell script or the DarkCloud executable itself.

We will focus mainly on the JavaScript variant. It drops four components: the AutoIt interpreter, an AutoIt script, a Lua runtime (a DLL capable of running Lua code) and a Lua script. Together they end up injecting DarkCloud into another process. The MSI variant drops the same set of components, although the file hashes differ, so both chains converge at this point. The PowerShell variant takes a different path and unpacks a batch file that finally runs DarkCloud.

The following diagram summarizes the different infection chains..
<p align="center">
<img src="/assets/images/DarkCloud/darkcloud_overview.png">
</p>

The most recent version found during this research is DarkCloud V5.0. Not every V5.0 sample is the same, as some builds include more tools than others. This may depend on the plan purchased or on the options selected in the builder, although we could not confirm it. One notable finding is that none of the analyzed samples included cryptocurrency wallet theft, a feature reported in earlier versions.

Despite these differences, the samples we observed had two things in common. The first is the lure, as the campaigns we analyzed used a supposed pending payment to trick the victim into opening the attachment, although others may rely on different themes. The second is the language, since all of the observed samples were written in Visual Basic 6 and we did not come across any .NET versions. This is probably a deliberate choice by the developer, as native VB6 code is harder to analyze than .NET and tends to be detected less by security products.
<p align="center">
<img src="/assets/images/DarkCloud/Examples_phishings.png">
</p>

The phishing emails we observed were written in Spanish and English. English allows operators to reach companies almost anywhere, while Spanish points to a more specific interest in Spain and Latin America. This is not new for DarkCloud, as a campaign reported in April 2025 already targeted Spanish organizations by impersonating a local ski equipment vendor. A pending payment also works well in both languages, since invoices and receipts are part of the daily routine of any company and employees in finance or administration are used to opening this kind of attachment.

## AutoIt variant (JS and MSI)

### <u>Initial access: Javascript</u>
The infection starts when the victim extracts the attachment and opens the JavaScript file, believing it to be a payment document. Windows runs this type of file through Windows Script Host by default, so a double click is enough to launch it, with no browser involved.

<p align="center">
<img src="/assets/images/DarkCloud/JS_file.png">
</p>
Before dropping anything, the script runs a block of code obfuscated with Obfuscator.io, a public tool that hides the strings and makes the code hard to read. This block also includes the debug protection offered by the tool, which floods an attached debugger with thousands of breakpoints and hangs the script if the function in charge of it has been altered. A regular victim will not notice it, since these breakpoints are ignored when there is no debugger.

Once deobfuscated, the real purpose of this block is persistence. The script copies itself to ProgramData posing as a Windows update component and registers that copy in the `UserInitMprLogonScript` value of the current user. Windows runs it at every logon, so the whole infection chain is repeated each time the victim signs in, with no need for administrator privileges.
```
File   C:\ProgramData\WindowsSecurityUpdate\WindowsSecurityUpdate.js
Key    HKCU\Environment\UserInitMprLogonScript
Value  wscript.exe "C:\ProgramData\WindowsSecurityUpdate\WindowsSecurityUpdate.js"
```
The script carries three files inside its own code, an executable, a ZIP archive and an AutoIt script. To recover them, it reads itself from disk, collects the fragments of each file.

Next, it creates a folder in ProgramData and writes the three files there. The folder name is random and consists of 15 to 20 uppercase letters, and the files share that same name with a different extension. This leaves a very recognizable pattern that can be used for hunting.

```
C:\\ProgramData\\([A-Z]{15,20})\\\1\.(exe|zip|ini)$
```
<p align="center">
<img src="/assets/images/DarkCloud/Files_created_js.png">
</p>

### <u>Initial access: MSI</u>
The same campaign is also delivered through an MSI package. In this case there is no obfuscated code to deal with. The victim opens what looks like a regular installer, and Windows processes it with msiexec.exe, a legitimate Microsoft binary.

The package copies four files to a folder inside the user's temporary directory. They are the same components seen in the JavaScript variant, although here they are stored directly in the installer and have fixed names. Yhwach, the name given to the AutoIt interpreter and its script, is also the name of the main villain of the manga Bleach.
%TEMP%\MyExtractedFolder\AppFiles\
 ```  
    Yhwach.exe         AutoIt interpreter (3.3.18.0)
    Yhwach.ini         AutoIt script
    vcruntime140.dll   Lua runtime
    environment.ini    Lua script
```
Once the files are in place, the installer runs three custom actions.

| Action             | Purpose                                                                |
| ------------------ | ---------------------------------------------------------------------- |
| `RunAppFromTemp`   | Runs `Yhwach.exe` with `Yhwach.ini` as an argument                     |
| `DeleteExtraFiles` |   Waits 4 seconds and deletes `environment.ini` and `vcruntime140.dll` |
| `SelfUninstall`    | Waits 6 seconds and silently uninstalls the MSI package                |

The last two run through hidden PowerShell windows and show the main difference between both variants. While the JavaScript stays on the system and runs at every logon, the MSI launches the infection once and removes its own traces. From this point on, both variants follow the same path.

### <u>AutoIt Loader</u>
At this point both variants run the same AutoIt script. It is only 3 KB in size and contains no payload. Its job is to load the Lua runtime and make it run the next stage.

The obfuscation is light. Variable names are long random strings, the code is padded with tabs, and the character ç is inserted inside every string and removed at runtime with StringReplace. Once cleaned, the script looks like this.

```vb
#NoTrayIcon
Local $hDll = DllOpen(@ScriptDir & "\vcruntime140.dll")
If $hDll = -1 Then Exit

Local $L = DllCall($hDll, "ptr:cdecl", "luaL_newstate")[0]
If @error Or Not $L Then
    DllClose($hDll)
    Exit
EndIf

DllCall($hDll, "none:cdecl", "luaL_openlibs", "ptr", $L)
Local $script = @ScriptDir & "\environment.ini"
Local $status = DllCall($hDll, "int:cdecl", "luaL_loadfile", "ptr", $L, "str", $script)[0]
If $status = 0 Then
    DllCall($hDll, "int:cdecl", "lua_pcall", "ptr", $L, "int", 0, "int", 0, "int", 0)
EndIf

DllCall($hDll, "none:cdecl", "lua_close", "ptr", $L)
DllClose($hDll)
```
The function names give the trick away. The real vcruntime140.dll is a Microsoft library that has nothing to do with Lua, so this file is a Lua runtime using its name to go unnoticed. The script creates a Lua environment, loads environment.ini, which is not a configuration file but a Lua script, and runs it. The #NoTrayIcon directive hides the AutoIt icon that would otherwise appear in the taskbar.

This design splits the attack into harmless looking pieces. The AutoIt interpreter is legitimate, the DLL only runs Lua code, and the malicious logic stays in a file with a .ini extension.

### <u>Lua Loader</u>
The environment.ini file is the last stage before DarkCloud. It is a Lua script of around 650 KB, and almost all of that size comes from a single Base64 string that contains the final payload. The strings are obfuscated with decimal escape codes, so \107 stands for the letter k, and the variables have been reduced to single letters.

The script relies on the ffi and bit modules, which are specific to LuaJIT. The first one is the key to this stage, as it allows Lua code to call Windows API functions directly. Its main routine is short.
```lua
local ffi = require("ffi")
local bit = require("bit")
local key = {18, 52, 86}   -- 0x12 0x34 0x56

local function main()
    local targets = {
        "C:\\Windows\\SysWOW64\\ping.exe",
        "C:\\Windows\\SysWOW64\\mshta.exe",
        "C:\\Windows\\SysWOW64\\rundll32.exe",
        "C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\csc.exe",
        "C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\RegAsm.exe",
        "C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\MSBuild.exe"
    }
    math.randomseed(os.time())
    local target = targets[math.random(1, #targets)]

    local payload, size = base64_decode(embedded_exe_base64)
    if not payload or size == 0 then return end

    xor_decrypt(payload, size)
    process_hollowing(target, payload, size)
end

pcall(main)
```
The payload is decoded from Base64 and decrypted with a three byte XOR key. The script then picks one of six legitimate Windows programs at random and injects DarkCloud into it using process hollowing, a technique also known as RunPE.
<p align="center">
<img src="/assets/images/DarkCloud/final_loader.png">
</p>

The chosen program is started in a suspended state, so it never runs its own code. The script removes the original image from memory, writes DarkCloud in its place, redirects the entry point and resumes the execution. From that moment DarkCloud runs under the name of a Microsoft binary, and the decrypted payload is never written to disk.

## Powershell variant
This variant takes a different path, with no AutoIt or Lua involved. The first script is a simple loader that carries the next stage encrypted inside its own code. The payload is encoded in Base64 and encrypted with AES-256 in CBC mode, but the key and the IV are stored in plain text right next to it, so it can be decrypted without running the sample.
```powershell
$cryptoKeyMaterial    = 'kYO3xUJpdQ9capeNza8ItoTjqBOKzQzdg6PizVyci5E='
$initializationVector = '6Ig54NM3+d7Z06QHdvUcCw=='

$payloadBytes = ConvertFrom-Base64String -InputString $encryptedPayload
$keyBytes     = ConvertFrom-Base64String -InputString $cryptoKeyMaterial
$ivBytes      = ConvertFrom-Base64String -InputString $initializationVector

$decryptedBytes  = Invoke-AesDecrypt -CipherData $payloadBytes -SecretKey $keyBytes -IvVector $ivBytes
$decryptedScript = [System.Text.Encoding]::UTF8.GetString($decryptedBytes)

Invoke-Expression $decryptedScript
```

Once decrypted, the result is passed to Invoke-Expression, which runs it directly in memory. This second stage is another PowerShell script, and it is never written to disk by the loader.

The new script hides a .NET library called MACHINEE.dll under several layers. A Base64 string is decrypted with a repeating XOR key, and the result is again a Base64 string that contains the library. The script loads it in memory through reflection, so it never touches the disk either.

This library is not DarkCloud but the injector. The script calls its LAUNCHER method with two arguments, the path of aspnet_compiler.exe and the bytes of the final payload, which is DarkCloud. The library then performs process hollowing, the same technique used by the Lua script, although this time the target is always the same legitimate .NET Framework tool.

```powershell
$Sentinel = "aspnet_compiler"
$xorKey   = "WWaDazKR6@@^^"

while ($true) {
    if (-not (Test-ProcessAbsent -Name $Sentinel)) {
        Start-Sleep -Seconds 5
        continue
    }

    $recovered     = ConvertFrom-MaskedBlob -CipherText $encodedFragment -SecretKey $xorKey
    $assemblyBytes = [Convert]::FromBase64String($recovered)

    $hostExe  = 'C:\Windows\Microsoft.NET\Framework\v4.0.30319\aspnet_compiler.exe'
    $callArgs = @($hostExe, $extraData)

    Invoke-InMemoryAssembly -RawAssembly $assemblyBytes `
                            -TypeName 'MACHINEE.WHORE' `
                            -MethodName 'LAUNCHER' `
                            -Arguments $callArgs

    Start-Sleep -Seconds 5
}
```
The most interesting part is the loop that controls the injection. The script checks every 5 seconds whether aspnet_compiler.exe is running, and if it is not, it launches the injection again. This works as a watchdog that brings DarkCloud back whenever its process ends, as long as the script is still running.

## DarkCloud
Regardless of the variant, every chain ends with the same goal, running DarkCloud inside a legitimate process. The analyzed samples are written in Visual Basic 6 and compiled to native code, which makes them harder to read than a regular .NET stealer.

### <u>Anti-analysis checks</u>

The first thing DarkCloud does is make sure that it is not being analyzed. It runs three checks in order, and if any of them fails it closes immediately without stealing anything.

1. **File name.** Analysts and sandboxes often name samples after their hash, so DarkCloud goes through its own file name character by character and stops if it only finds hexadecimal digits. Simply renaming the file is enough to bypass this check.

2. **Running processes.** The malware lists the active processes through WMI and compares them with twelve analysis tools. A partial match is enough, so `vmtools` also detects `vmtoolsd.exe`, the service that VMware installs in its virtual machines.
	
	```
	apatedns   autoit     autoruns   fiddler    idaq       procexp
	procmon    tcpview    vmtools    vxstream   windbg     wireshark
	```

	In addition, the system must have more than 50 running processes, since a freshly installed sandbox usually has fewer than a computer in daily use.

3. **Hardware.** The last check, also made through WMI, rejects machines that look too small to be real.

	| Resource | Minimum required |
	|---|---|
	| Total disk size | 60 GB |
	| RAM | 1 GB |
	| Logical processors | 2 |

It is worth noting that `autoit` is on the list, even though two of the infection chains rely on it. The conflict is avoided because the interpreter runs under a different name, either random or `Yhwach.exe`.

### <u>Working directory</u>

Once the checks are passed, DarkCloud builds the path of the folder where it will store everything it collects.

```
%APPDATA%\Microsoft\Windows\Templates\<COMPUTERNAME>-<USERNAME>
```

The location is well chosen. The Templates folder is part of Windows and users rarely open it, so a new subfolder is likely to go unnoticed. Using the computer and user names also gives each victim a unique folder and makes it easy for the operator to know where the data comes from.

Before creating it, the malware looks for a library capable of reading SQLite databases, the format used by browsers to store their data. It first searches for `winsqlite3.dll`, which is included in modern versions of Windows. If it is not there, DarkCloud extracts its own copy, `vbsqlite3.dll`, from its resources and writes it to the working directory.
<p align="center">
<img src="/assets/images/DarkCloud/vbsqlite.png">
</p>

Then it checks whether the folder exists and creates it if needed. This order reveals a mistake by the developer, because the library is written before the folder has been created. On a system without `winsqlite3.dll`, the first execution cannot save the file, and since errors are ignored, the malware continues without being able to read the databases.

From this point on, the folder is used to store the copies of the browser databases and the final report, an HTML file named after the computer and the user.

### <u>Browser data</u>

Browsers are the main target of DarkCloud. It looks for them in two ways. First, it goes through the folders inside `%LOCALAPPDATA%` and `%APPDATA%` searching for the structure used by browser profiles, so it can find browsers that its authors never considered. Then it checks a hardcoded list of more than 30 paths.

| Engine | Browsers |
|---|---|
| Chromium | Chrome, Edge, Opera, Vivaldi, Yandex, Chromium, Comodo Dragon, Epic Privacy Browser, Torch, Iridium, CentBrowser, CocCoc, 360Chrome, ChromePlus, 7Star, Chedot, Elements Browser, Kometa, Orbitum, Sputnik, Uran, Citrio, Coowon, Liebao, QIP Surf |
| Gecko | Firefox, Waterfox, Pale Moon, K-Meleon, IceDragon, Cyberfox, BlackHawK, Thunderbird |

Chromium browsers store this information in SQLite databases. DarkCloud makes a copy of them first, as the originals may be locked while the browser is open, and then extracts the data with two SQL queries.

| Database | Stolen data |
|---|---|
| `Login Data` | URL, username and password |
| `Web Data` | Name on card, card number, expiration date and card type |

The passwords and card numbers are encrypted, and the method depends on the version of the browser. DarkCloud checks the first characters of each value to know how to decrypt it.

| Prefix | Protection | How DarkCloud handles it |
|---|---|---|
| None | DPAPI | Decrypts it directly through Windows |
| `v10`, `v11` | AES-GCM | Takes the key from the `Local State` file and decrypts it with DPAPI |
| `v20` | App-Bound Encryption | Uses a dedicated module |

### <u>App-Bound Encryption bypass</u>

Since version 127, Chrome protects sensitive data such as cookies with App-Bound Encryption (ABE): the key can only be recovered through a browser elevation service (the `IElevator` COM interface), which checks that the caller runs from the browser's installation directory. DPAPI alone is no longer enough.

DarkCloud handles this with a helper executable written in C/C++ and embedded in the VB6 binary. It targets Chrome, Edge, Brave and Avast Secure Browser. The stealer first checks whether a decrypted key already exists. If not, it reads `app_bound_encrypted_key` from the browser's `Local State` file and writes it to disk. The helper is then placed in the browser's installation directory and executed, so that it passes the path check, calls `IElevator` and saves the decrypted key for the stealer to read.

Writing to `Program Files` requires administrator privileges. In one of its execution paths, the sample writes the encoded helper and a VBScript to `C:\Users\Public`, and runs the script with `runas`, which can trigger a UAC prompt.

```
C:\Users\Public\EncKey<browser>.txt      Encrypted key
C:\Users\Public\<browser>.txt            Decrypted key
C:\Users\Public\strEncodedData.txt       Encoded helper
C:\Users\Public\strEncodedData.vbs       Script that writes it to disk
```

### <u>Email, FTP and messaging clients</u>

DarkCloud does not stop at browsers. It also looks for the credentials saved by other applications, either in their configuration files or in the Windows registry.

| Application | Type | Source |
|---|---|---|
| Outlook | Email | Registry |
| FileZilla | FTP | `recentservers.xml`, `sitemanager.xml` |
| CoreFTP | FTP | Registry |
| WinSCP | FTP | Registry |
| Pidgin | Messaging | `accounts.xml` |

Outlook receives the most attention. The malware goes through the mail profiles of the user and collects addresses, servers, usernames and passwords for the POP3, IMAP, SMTP and HTTP accounts configured in them, with support for Outlook 2013 and later versions.

To read the registry, DarkCloud does not use the usual Windows functions. It makes the queries through WMI with the `StdRegProv` class, a less common method that can go unnoticed by tools that only monitor direct access to the registry.

FTP credentials are especially valuable, since they often give access to web servers. An attacker can use them to host malware or phishing pages on legitimate sites, turning a victim into part of the infrastructure of the next campaign.

In some cases, DarkCloud has also been seen stealing credentials from Foxmail, an email client that is very popular in China, although we did not find this feature in the code we analyzed.

#### <u>Email contacts</u>

Some DarkCloud samples go one step further and also steal the contacts of the victim. In the build where we found this function, it targets three email clients, Thunderbird, 163Mail and eM Client.

DarkCloud checks them one by one. If it finds contacts, it writes them to a text file inside its working directory, with a different file for each client.

```
Contacts_Thunderbird_<COMPUTERNAME>_<USERNAME>_<date> <time>.txt
Contacts_163MailContacts_<COMPUTERNAME>_<USERNAME>_<date> <time>.txt
Contacts_EMClient10Contacts_<COMPUTERNAME>_<USERNAME>_<date> <time>.txt
```

Each file is sent to the attacker separately, as soon as it is created, using the same exfiltration function as the rest of the stolen data.

This function was not present in every sample, so it may be another optional module.

Contacts may look less valuable than passwords, but they are very useful for the attacker. A list of real addresses, combined with a stolen email account, makes it possible to send new phishing emails that come from someone the recipient already knows.

### <u>Use of WMI</u>

DarkCloud relies on WMI in several stages, both to study the system before acting and to read the registry without using the usual Windows functions.

| Query | Data | Purpose |
|---|---|---|
| `Select * from Win32_Process` | Name and number of processes | Anti-analysis |
| `Select * from Win32_LogicalDisk` | `size` | Anti-analysis |
| `Select * from Win32_ComputerSystem` | `TotalPhysicalMemory` | Anti-analysis |
| `SELECT * FROM Win32_Processor` | `NumberOfLogicalProcessors` | Anti-analysis |
| `SELECT * FROM Win32_Processor` | `Name` | Victim report |
| `SELECT * FROM Win32_OperatingSystem` | `Caption` | Victim report |

The registry is read through the `StdRegProv` class, located in the `root\default` namespace.

| Method | Purpose |
|---|---|
| `EnumKey` | List the sessions and profiles saved by each application |
| `EnumValues` | List the values of each profile |
| `GetStringValue` | Read servers, usernames and passwords |
| `GetBinaryValue` | Read data stored in binary format, such as Outlook passwords |

### <u>Screenshots and keylogging</u>
Not all the samples share the same features. Some of them include code to take screenshots and record keystrokes, while in others these functions are missing.

When they are present, the screenshot function captures the whole desktop and sends the image through the same exfiltration channel as the rest of the data. The keylogger checks the state of the keys with GetAsyncKeyState, which allows it to capture passwords that are typed by hand and never saved in any application.

This difference suggests that DarkCloud is assembled from optional modules. The builder lets the customer choose the features of each sample, and the selection may also depend on the plan purchased, although we could not confirm this last point. In practice, two samples of the same version can behave very differently, so not finding a feature in one of them does not mean that DarkCloud lacks it.
<p align="center">
<img src="/assets/images/DarkCloud/different_functions_darkcloud.png">
</p>

### <u>Persistence</u>

In the DarkCloud build delivered by the PowerShell variant, we found a function that creates persistence on its own, without the help of the loader.

It first checks whether its copy already exists inside the `Templates` folder. If it does, the function ends without doing anything else. If it does not, DarkCloud follows these steps.

1. It gets the path and name of the executable that is currently running.
2. It reads the whole file and writes a copy into the `Templates` folder.
3. It uses `WScript.Shell` and `RegWrite` to add the path of that copy to the `RunOnce` registry key.

| Element | Value |
|---------|-------|
| Copy | `%APPDATA%\Microsoft\Windows\Templates\yponomeutidae.exe` |
| Registry key | `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce` |
| Value name | `firepinks` |

There is an interesting detail here. Windows deletes `RunOnce` values when they are executed, and DarkCloud does not create the value again if the copy is still on disk. As a result, this persistence only works for the next logon.

### <u>Exfiltration</u>

Everything DarkCloud steals is kept in memory while it goes through browsers, email clients and FTP applications. Once it has finished, it checks whether anything was actually collected. If there is nothing to send, no report is created.

#### <u>The HTML report</u>

When there is data, DarkCloud writes it to a single HTML file inside its working directory. The name combines the computer name, the user name and the current date and time.

```
<COMPUTERNAME>-<USERNAME><date and time>.html
```

The report starts with a short profile of the victim, followed by the stolen data.

```
Time: 
User Name: 
Computer Name: 
OS FullName: 
CPU: 
Agent: DARKCLOUD V5.0
```
The following image shows an example of a report opened in a browser.
<p align="center">
<img src="/assets/images/DarkCloud/example_html.png">
</p>

The last line is a gift for analysts, since the malware signs its own report with its name and version.

#### <u>The PW_ label</u>

DarkCloud also builds a text label for each victim, and it always starts with `PW_`.

```
PW_<COMPUTERNAME>-<USERNAME>-<victim identifier>
```

The prefix most likely stands for passwords. This label is handed to the sending functions together with the report, which probably helps the operator tell victims and types of stolen data apart.

#### <u>Exfiltration methods</u>
The code includes four exfiltration methods, SMTP, FTP, HTTP and Telegram. Each one is controlled by its own flag, so the operator can choose which one to use in each build.

In the analyzed samples only SMTP and telegram was enabled. The FTP fields still contained placeholders such as `@StrFtpUser`, which suggests that the builder starts from a common template and only fills in the chosen method.

If the report is sent successfully, DarkCloud deletes the HTML file from disk. If it fails, the file stays in the working directory, which makes that folder a good place to look during an investigation.

## Further Insights

DarkCloud is not hidden in a private forum. It has its own public website, where it is advertised as "Best Surveillance Software for Parents, Spouses and Employers". The list of features tells a different story, since it includes password recovery, a crypto wallet grabber and a clipper.

We could not find the price of V5.0. The following prices belong to V4.9, the closest version we were able to document.

<p align="center">
<img src="/assets/images/DarkCloud/pricing.png">
</p>

The lifetime license costs about the same as three months of the Standard package, which makes DarkCloud very accessible for attackers with few resources.

All three packages offer exactly the same features, so buyers only pay for time. This means that the differences we found between samples probably come from the options chosen when each build was created, and not from the price paid.

Several of the advertised features match what we saw during the analysis.

| Advertised feature | Seen in the analyzed samples |
|--------------------|------------------------------|
| Credentials | Yes |
| Contacts | Yes, in some samples |
| Screenshot | Yes, in some samples |
| Startup | Yes, in some samples |
| Anti Sandbox | Yes |
| Cookies | Not found |
| Crypto Wallets | Not found |
| Clipper | Not found |

The website also promises full setup support through AnyDesk or TeamViewer, so the buyer does not need technical knowledge to start a campaign.

## Intel
An older version of the builder, V2.5, was shared in the XSS forum. It helps to understand why the samples we analyzed are so different from each other.
<p align="center">
<img src="/assets/images/DarkCloud/darkcloud_panel.png">
</p>

The first block sets the exfiltration method. The buyer can choose between SMTP, web panel, Telegram and FTP, but only one of them can be selected at a time. These are the same four methods we found in the code of V5.0, where only one was enabled. Even the default SMTP port, 465, is the same one used by our sample.

The right side contains the modules, and each one has its own checkbox.

| Builder option | Related behavior in V5.0 |
|----------------|--------------------------|
| Credentials | Theft of passwords from browsers, email and FTP clients |
| Contacts | `Contacts_*.txt` files |
| Screenshot | Screen capture found in some samples |
| StartUp | Persistence through `RunOnce` |
| Anti Bots | Probably the anti-analysis checks |

There are also options for cookies, messages, keylogging, wallets, documents and CryptoSwaper. The last one is probably related to the fields for Bitcoin and other wallets, where the attacker would write the addresses used to replace those copied by the victim.

The title of the window shows the days left in the subscription, and the `HWID Change` button suggests that each license is tied to a single computer.

V2.5 is much older than the version analyzed in this post, so the current builder may look different. Even so, the match between its options and our samples suggests that the main idea has not changed.

## Detection opportunities
- [TA0002][T1059.007] JavaScript dropping files into ProgramData

  ```
  (Process) wscript.exe "<file>.js"
  (Drops) C:\\ProgramData\\([A-Z]{15,20})\\\1\.(exe|zip|ini)$
  ```
- [TA0003][T1037.001] Logon script created by the JavaScript

  ```
  (Registry) HKCU\Environment
  (Value) UserInitMprLogonScript
  (Data) wscript.exe "C:\ProgramData\WindowsSecurityUpdate\WindowsSecurityUpdate.js"
  ```
- [TA0005][T1218.007] MSI dropping files into the Temp folder

  ```
  (Process) msiexec.exe /i "<file>.msi"
  (Drops) %TEMP%\MyExtractedFolder\AppFiles\<name>.exe
          %TEMP%\MyExtractedFolder\AppFiles\<name>.ini
          %TEMP%\MyExtractedFolder\AppFiles\environment.ini
          %TEMP%\MyExtractedFolder\AppFiles\vcruntime140.dll
  ```
- [TA0005][T1055.012] Process hollowing from the PowerShell loader

  ```
  (Parent) powershell.exe
  (Child) aspnet_compiler.exe
  ```
- [TA0005][T1055.012] Process hollowing from the Lua loader

  ```
  (Parent) AutoIt executable running from C:\ProgramData\ or %TEMP%
  (Child) ping.exe | mshta.exe | rundll32.exe | csc.exe | RegAsm.exe | MSBuild.exe
  ```
- [TA0003][T1547.001] DarkCloud persistence

  ```
  (Registry) HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce
  (Value) firepinks
  (Data) %APPDATA%\Microsoft\Windows\Templates\<redacted>
  ```
- [TA0009][T1074.001] Stolen data stored in the working directory

  ```
  (Folder) %APPDATA%\Microsoft\Windows\Templates\<COMPUTERNAME>-<USERNAME>\
  (Files) LoginData | WebData | keyDBPath.db | vbsqlite3.dll | Contacts_*.txt | <COMPUTERNAME>_<USERNAME>_*.html
  ```
- [TA0006][T1555.003] Browser databases opened by a process that is not a browser

  ```
  (Files) *\User Data\*\Login Data | *\User Data\*\Web Data | *\Profiles\*\key4.db
  ```
- [TA0010][T1048.002] SMTP traffic from a process that is not an email client

  ```
  (Destination) cphost17.qhoster[.]net:465
  (Processes) aspnet_compiler.exe | RegAsm.exe | MSBuild.exe | csc.exe
  ```
## TTPs
[TA0001][T1566.001] Phishing: Spearphishing Attachment<br>
[TA0002][T1204.002] User Execution: Malicious File<br>
[TA0002][T1047] Windows Management Instrumentation<br>
[TA0002][T1059.001] Command and Scripting Interpreter: PowerShell<br>
[TA0002][T1059.003] Command and Scripting Interpreter: Windows Command Shell<br>
[TA0002][T1059.005] Command and Scripting Interpreter: Visual Basic<br>
[TA0002][T1059.007] Command and Scripting Interpreter: JavaScript<br>
[TA0002][T1059.010] Command and Scripting Interpreter: AutoHotKey & AutoIT<br>
[TA0002][T1059.011] Command and Scripting Interpreter: Lua<br>
[TA0003][T1037.001] Boot or Logon Initialization Scripts: Logon Script (Windows)<br>
[TA0003][T1547.001] Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder<br>
[TA0005][T1027] Obfuscated Files or Information<br>
[TA0005][T1027.013] Obfuscated Files or Information: Encrypted/Encoded File<br>
[TA0005][T1036.005] Masquerading: Match Legitimate Resource Name or Location<br>
[TA0005][T1055.012] Process Injection: Process Hollowing<br>
[TA0005][T1070.004] Indicator Removal: File Deletion<br>
[TA0005][T1140] Deobfuscate/Decode Files or Information<br>
[TA0005][T1218.007] System Binary Proxy Execution: Msiexec<br>
[TA0005][T1497.001] Virtualization/Sandbox Evasion: System Checks<br>
[TA0005][T1564.003] Hide Artifacts: Hidden Window<br>
[TA0005][T1620] Reflective Code Loading<br>
[TA0005][T1622] Debugger Evasion<br>
[TA0006][T1552.001] Unsecured Credentials: Credentials In Files<br>
[TA0006][T1552.002] Unsecured Credentials: Credentials in Registry<br>
[TA0006][T1555] Credentials from Password Stores<br>
[TA0006][T1555.003] Credentials from Password Stores: Credentials from Web Browsers<br>
[TA0007][T1012] Query Registry<br>
[TA0007][T1033] System Owner/User Discovery<br>
[TA0007][T1057] Process Discovery<br>
[TA0007][T1082] System Information Discovery<br>
[TA0007][T1083] File and Directory Discovery<br>
[TA0009][T1005] Data from Local System<br>
[TA0009][T1056.001] Input Capture: Keylogging<br>
[TA0009][T1074.001] Data Staged: Local Data Staging<br>
[TA0009][T1113] Screen Capture<br>
[TA0010][T1048.002] Exfiltration Over Alternative Protocol: Exfiltration Over Asymmetric Encrypted Non-C2 Protocol<br>
[TA0010][T1048.003] Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol<br>
[TA0010][T1567] Exfiltration Over Web Service

## Indicators of Compromise (IOCs)
### SHA256 Hashes

* 8af8746fd859d07e7bfa10277708c105e1a3a99ee1cc678755c1b755e427d602 - JavaScript dropper (.js)
* 8c5c8d1b967e40d49d69af67ec44c4d496b52d7b490cff978a6c9f5df1982371 - ZIP dropped by the JavaScript (<random_name>.zip)
* c72a53aac610267bd35cba0a71e1fbd3ab1caeab12c8713321cdf125d30bf8bd - AutoIt loader (<random_name>.ini)
* ec66050d8a47114fe57ee5f86aac0e0d22788d1a40eb1973b648643d5e27312d - Lua loader (environment.ini)
* 41def1bee0cdb7c97d39f74676914dc994e9b571d403334a991e67832e074f53 - DarkCloud payload from the JavaScript chain
* 46fa8e406baa2a1ed5741208381a6a37597458a14fad1d534ba4933c20ad1792 - PowerShell loader (.ps1)
* a072a84f367efdff5709583aef68ad09d48c9ce7e9dee1ce24845da19a428636 - DarkCloud payload from the PowerShell chain
* bc0b1e172b1505ee2a202a3a61f7133631523c936b37ef645612ca51ed4e87d0 - MSI dropper (.msi)
* 8f558e3d79410873e815b13b37cbd109073486be1110d8b27e8c1c13462e4087 - DarkCloud payload delivered directly
* 14b74ae42a9e04e0fd759843e7a39c0450bb64f182e54a2618068372f4db8329 - SQLite library dropped by DarkCloud (vbsqlite3.dll)

### SMTP

| Server | Port | Sender | Receiver |
|--------|------|--------|----------|
| `cphost17.qhoster[.]net` | 465 (SSL) | `winnerman2026@exzwzc[.]com` | `onwalogs@exzwzc[.]com` |
| `mail.trimnt[.]com` | 465 (SSL) | `D@trimnt[.]com` | `D2@trimnt[.]com` |

### Telegram

| Bot ID | Chat ID |
|--------|---------|
| `8870507021` | `7520501621` |

