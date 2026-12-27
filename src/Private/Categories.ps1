# One row per persistence mechanism. Stage is when it runs:
#   Boot   = when Windows starts        SignIn = when a user signs in
#   Event  = on a schedule or trigger   App    = when some other program opens
# Check is the plain-language advice shown in the report.

$script:Categories = @{
    RunKey          = @{ Title = 'Run key'; Stage = 'SignIn'; Technique = 'T1547.001'; Check = 'Ask whether you installed this program and want it at sign-in. Settings > Apps > Startup shows most of these.' }
    StartupFolder   = @{ Title = 'Startup folder'; Stage = 'SignIn'; Technique = 'T1547.001'; Check = 'Open the folder and look at what the shortcut or script points to before running anything.' }
    Winlogon        = @{ Title = 'Winlogon'; Stage = 'SignIn'; Technique = 'T1547.004'; Check = 'Shell should be explorer.exe and Userinit should be userinit.exe. Kiosk software is the usual legitimate exception.' }
    ActiveSetup     = @{ Title = 'Active Setup'; Stage = 'SignIn'; Technique = 'T1547.014'; Check = 'Runs once per user. Browsers and Windows components use it; anything else deserves a look.' }
    LogonScript     = @{ Title = 'Logon script'; Stage = 'SignIn'; Technique = 'T1037.001'; Check = 'Rarely set by hand. Ask your administrator whether it is part of a managed setup.' }
    Service         = @{ Title = 'Service'; Stage = 'Boot'; Technique = 'T1543.003'; Check = 'Match the service to installed software, then check the file, signer and install date.' }
    Driver          = @{ Title = 'Driver'; Stage = 'Boot'; Technique = 'T1543.003'; Check = 'Drivers run inside the kernel. An unsigned or unexpected one should be explained by hardware or security software you use.' }
    BootExecute     = @{ Title = 'Boot execute'; Stage = 'Boot'; Technique = 'T1547'; Check = 'The normal value is autocheck autochk *. Disk tools sometimes add an entry until the next restart.' }
    LsaPackage      = @{ Title = 'LSA package'; Stage = 'Boot'; Technique = 'T1547.005'; Check = 'These DLLs load into the process that handles passwords. Identify the vendor before trusting an unfamiliar one.' }
    PrintMonitor    = @{ Title = 'Print monitor'; Stage = 'Boot'; Technique = 'T1547.010'; Check = 'Should belong to Windows, a printer vendor or a PDF printer.' }
    TimeProvider    = @{ Title = 'Time provider'; Stage = 'Boot'; Technique = 'T1547.003'; Check = 'Normally only w32time.dll and vmictimeprovider.dll appear here.' }
    ScheduledTask   = @{ Title = 'Scheduled task'; Stage = 'Event'; Technique = 'T1053.005'; Check = 'Open Task Scheduler, find the task and review its author, triggers and history.' }
    WmiSubscription = @{ Title = 'WMI subscription'; Stage = 'Event'; Technique = 'T1546.003'; Check = 'Few home PCs have these. Management tools add them at work, so confirm which tool owns it.' }
    BitsJob         = @{ Title = 'BITS job'; Stage = 'Event'; Technique = 'T1197'; Check = 'Download jobs seldom need to run a command when they finish. Find out which program created the job.' }
    ServiceRecovery = @{ Title = 'Service recovery command'; Stage = 'Event'; Technique = 'T1543.003'; Check = 'This command runs when the service crashes. Check it belongs to the same vendor as the service.' }
    Screensaver     = @{ Title = 'Screensaver'; Stage = 'Event'; Technique = 'T1546.002'; Check = 'Screensavers are ordinary programs. A .scr file outside the Windows folder needs an explanation.' }
    ImageHijack     = @{ Title = 'Image File Execution Options'; Stage = 'App'; Technique = 'T1546.012'; Check = 'Launches a different program when the named one starts. Debuggers and Process Explorer are the common legitimate users.' }
    AppInit         = @{ Title = 'AppInit DLL'; Stage = 'App'; Technique = 'T1546.010'; Check = 'Loads into most desktop programs. Modern software should not need it.' }
    AppCert         = @{ Title = 'AppCert DLL'; Stage = 'App'; Technique = 'T1546.009'; Check = 'Empty on almost every PC. Treat any entry as unexpected until proven otherwise.' }
    ComHijack       = @{ Title = 'COM override'; Stage = 'App'; Technique = 'T1546.015'; Check = 'A per-user setting replaces a system-wide component. Per-user installs of OneDrive and Teams do this legitimately.' }
    PsProfile       = @{ Title = 'PowerShell profile'; Stage = 'App'; Technique = 'T1546.013'; Check = 'Read the script. It runs every time PowerShell opens.' }
    NetshHelper     = @{ Title = 'Netsh helper DLL'; Stage = 'App'; Technique = 'T1546.007'; Check = 'Should belong to Windows or to a VPN or network product you installed.' }
    Accessibility   = @{ Title = 'Accessibility tool'; Stage = 'App'; Technique = 'T1546.008'; Check = 'These can be opened from the lock screen, so a swapped file gives access without a password.' }
    CmdAutoRun      = @{ Title = 'Command Prompt AutoRun'; Stage = 'App'; Technique = 'T1546'; Check = 'Runs whenever cmd.exe opens. Some developer tools, such as Conda and Clink, set this.' }
}
