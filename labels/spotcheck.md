# Spot-check: 15 incidents, aap ka faisla

Har incident ke neeche `Faisla:` ke aage sirf ek lafz likhein: `malicious`, `benign` ya `unsure`.
Claude ka label jaan boojh kar yahan nahi likha. Pehle apna faisla likhein, `labels/incidents.yaml` baad mein dekhein.
Mukammal events dashboard (`report/index.html`) mein hain, lekin wahan label bhi nazar aata hai, is liye pehle yahan faisla kar lein.

- **malicious**: kam az kam ek event attacker ka kaam hai
- **benign**: sab kuch system ya admin ka normal kaam hai
- **unsure**: jo dikh raha hai us se pata nahi chalta

Jab ho jaye: `uv run tg label spotcheck`

## 1. SDWIN-190518211456/workstation5/1
User `pgustavo` ke PowerShell ne doosre computer (172.18.39.6) ke port 5985 par 3 connections banaye. 5985 WinRM ka port hai, yaani remote PowerShell. Kaunsi command chali, yeh nahi dikh raha.
Faisla:

## 2. SDWIN-190518210125/workstation5/1
`CollectGuestLogs.exe` (folder `C:\WindowsAzure\GuestAgent_...`) ne `lsass.exe` ki file kholi, phir SYSTEM user se `cmd` chalaya. Us ki apni command ek zip file mein logs jama karne ki hai.
Faisla:

## 3. SDWIN-190301174830/mordordc/1
Domain controller par user `pgustavo` (computer account nahi, aam user) ne Active Directory object par replication wala access istemal kiya. Sigma rule: "DcSync Indicator". Usi waqt workstation5 se DC par RPC aur Kerberos traffic aaya.
Faisla:

## 4. SDWIN-200914080546/workstation6/1
`WmiPrvSE.exe` (WMI) ne yeh command chalayi: `net user /add backdoor paw0rd1`.
Faisla:

## 5. SDWIN-190518184306/workstation6/1
Workstation6 par `CollectGuestLogs.exe` (folder `C:\WindowsAzure\GuestAgent_...`) ne `lsass.exe` ki file kholi aur SYSTEM user se `cmd` chalaya. Us ki command ek zip file mein logs jama karne ki hai.
Faisla:

## 6. SDWIN-190319020729/workstation5/1
PowerShell ne `net user` chalaya (computer ke users ki list). Us PowerShell ki apni command: `powershell.exe -noP -sta -w 1 -enc SQBGACgA...` (`-w 1` window chhupata hai, `-enc` ka matlab encoded command).
Faisla:

## 7. SDWIN-190519005224/workstation5/1
PowerShell mein in naamon ke aliases bane: `Invoke-ACLScanner`, `Find-GPOLocation`, `Invoke-UserHunter`. Saath hi domain controller se Kerberos aur SMB (IPC$) connections hain.
Faisla:

## 8. SDWIN-200918145959/mordordc/1
Domain controller par bohat se PowerShell module events hain: `Get-Module`, `Import-Module`, `ConvertFrom-StringData`. Shuru ke events `PSDesiredStateConfiguration` module ke load hone ke hain. Ek rule password policy parhne (`Get-ADDefaultDomainPasswordPolicy`) par bhi laga hai. 30 events hain, yahan sirf shuru ke 7 ka khulasa hai.
Faisla:

## 9. SDWIN-201022042947/mordordc/1
Domain controller par workstation5 se connections aaye. Rules: WinRM se remote PowerShell session, WinRM se process chala, aur Kerberos RC4 ticket. Saath PowerShell module load hone ke bohat se events hain. 30 events hain, yahan shuru ke 7 aur rules ka khulasa hai.
Faisla:

## 10. SDWIN-201022025808/workstation5/1
`cmd` se yeh chala: `mshta vbscript:Execute("CreateObject(""Wscript.Shell"").Run ""powershell -noexit -command Get-Service sysmon"":close")`. Is ne PowerShell khola jis ne Sysmon service ka status dekha.
Faisla:

## 11. SDWIN-190319020147/workstation5/1
PowerShell ne `net localgroup Administrators` chalaya (admins ki list). Us PowerShell ki apni command: `powershell.exe -noP -sta -w 1 -enc SQBGACgA...`.
Faisla:

## 12. SDWIN-201019002900/workstation5/1
`cmd` se yeh chala: `esentutl.exe /y /vss C:\windows/system32/config/SAM /d C:\ProgramData\SAM`. SAM file mein local users ke password hashes hote hain; command us ki copy `C:\ProgramData` mein banati hai.
Faisla:

## 13. SDWIN-220708104300/pedro01/1
User `pedro` ne `cmd.exe` se `powershell` chalaya, baghair kisi argument ke. Is ke ilawa koi event nahi.
Faisla:

## 14. SDWIN-210314014019/mxs01/1
Server mxs01 par Python ne apne hi computer (localhost) ke port 443 par baar baar connection kiya. Rules: web server process ne shak wala process chalaya, SYSTEM user se `whoami`, local users ki list. Saath Microsoft Monitoring Agent ki ek script bhi chali. 16 events hain, yahan shuru ke 7 aur rules ka khulasa hai.
Faisla:

## 15. SDWIN-201102163918/workstation5/1
User `wardog` ne Desktop se `Seatbelt.exe -group=user` chalaya.
Faisla:
