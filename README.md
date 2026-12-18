## About
AutoIPBan is a PowerShell script designed to run on a Windows Server in the background to prevent unwanted RemoteAccess to a server. It monitors Event ID 4625 (failed logins) and 4624 (successful logins) and automatically ban the IP addresses that have repeated failed login attempts within a configurable time period. The default is 5 fails within 24 hours.  
  
The program has an import/export functionality if you need to move lists between multiple servers. IPs can be banned manually from the list or by inputting the address. IPs can be whitelisted as well and there is also a protected list of whitelisted IP addresses in the program that you can edit if you open the .ps1 file. By default 1.1.1.1 is the only protected address, search for that and edit the list in $TrustedIPs to add more "protected" addresses (cannot be removed from Whitelist, noted by a * next to the address). The program creates firewall rules and audits those rules automatically within a configurable amount of time. All settings can be changed under the Settings menu.

## Installation
Put AutoIPBan.ps1 here:  
+ "C:\ProgramData\AutoIPBan\AutoIPBan.ps1"

## Launching
Open PowerShell as Administrator and launch AutoIPBan by typing:  
+ & "C:\ProgramData\AutoIPBan\AutoIPBan.ps1"
<img width="655" height="333" alt="image" src="https://github.com/user-attachments/assets/274f8db7-37c9-4735-bf49-f8b5f91d300c" />

## Main Screen
<img width="1286" height="843" alt="image" src="https://github.com/user-attachments/assets/726e4928-9727-4159-a2f6-7c972f09063a" />

## Settings
<img width="366" height="433" alt="image" src="https://github.com/user-attachments/assets/beea0f00-8c6b-4c96-9161-7a3c48ab22c1" />

## Actions In Progress
The program will display a screen similar to this whenever it is catching up on events, importing/exporting, an Audit is occurring, or a Clear All Bans is in progress. The screen will update as the action progresses and will return to the main menu when completed.

Program Initializing
<img width="1286" height="844" alt="image" src="https://github.com/user-attachments/assets/becb6e8a-e676-403f-b0ee-fcc832818b78" />


Audit in Progress
<img width="1285" height="842" alt="image" src="https://github.com/user-attachments/assets/05f8ac11-3dae-469b-bae1-468a81a35702" />


## Trusted IPs
Open C:\ProgramData\AutoIPBan\AutoIPBan.ps1 with Notepad++ or another similar application. Find this line: <b>$TrustedIPs = @(</b>  
Then add any IP addresses here that should be permanently whitelisted. Any that are added to TrustedIPs cannot be removed from the whitelist and will have a * next to them in the running program.

## Import/Export Lists
The program has the ability to export/import it's current whitelist and ban list. Click the Export Lists button to export the current list to a .json file. From here, copy the file to another server and click the Import Lists button to import the new data. The lists are merged, it will never remove anything!

## Task Scheduler
I recommend having creating a task to automatically start AutoIPBan when your server launches. Open "Task Scheduler" on your Windows Server and click "Create Task..." and input the follow settings:
+ General - Name = AutoIPBan and click "Run with highest privileges"
+ Triggers - Click "New..." and select "At startup" in the drop-down menu, Enabled is checked by default click OK
+ Actions - Click "New..." and select "Start a program" in the drop-down menu, Program/Script = powershell.exe then Add arguments = -NoProfile -ExecutionPolicy Bypass -STA -File "C:\ProgramData\AutoIPBan\AutoIPBan.ps1" and Start in = C:\ProgramData\AutoIPBan
+ Conditions - All blank don't change
+ Settings - All of these should be checked: Allow task to be run on demand, Run task as soon as possible after a scheduled start is missed, If the task fails, restart every 1 minute up to 3 times, If the running task does not end when requested, force it to stop

Once the task is made you can start and stop the program easily from here by clicking "Run" and "End" in Task Scheduler
