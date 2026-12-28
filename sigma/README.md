# Sigma rules

Persistence Hunter looks at a PC **now**. These rules watch for the moment something changes, using the logs in your SIEM. Use both: the scan finds what is already there, and the rules catch the next one.

[Sigma](https://sigmahq.io/) is a shared format for detection rules. A converter turns each file into a search for Splunk, Microsoft Sentinel, Elastic and others.

## What you need

[Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) with registry events 12 and 13 turned on for these places. Without those events the rules have nothing to match.

## Use them

```
pip install sigma-cli
sigma plugin install splunk
sigma plugin install sysmon
sigma convert -t splunk -p sysmon sigma/
```

## Rules

| File | Watches for |
| --- | --- |
| [office_test_dll.yml](office_test_dll.yml) | Office Test DLL Persistence |
| [windows_load_value.yml](windows_load_value.yml) | Old Windows Load Value Set |
| [network_provider_dll.yml](network_provider_dll.yml) | Network Provider Changed |
| [file_type_hijack_user.yml](file_type_hijack_user.yml) | File Type Hijacked for One User |
| [dotnet_startup_hook.yml](dotnet_startup_hook.yml) | .NET Startup Hook or AppDomain Manager Set |
| [dns_autodial_dll.yml](dns_autodial_dll.yml) | Winsock or DNS Server DLL Hook Set |
| [telemetry_command.yml](telemetry_command.yml) | Telemetry Command Changed |
| [crash_debugger.yml](crash_debugger.yml) | Crash or Hang Debugger Set |
| [rdp_startup_program.yml](rdp_startup_program.yml) | Remote Desktop Startup Program Set |
| [modify_button.yml](modify_button.yml) | Installed Program Modify Command Points to a User Folder |
| [hidden_scheduled_task.yml](hidden_scheduled_task.yml) | Scheduled Task Hidden by Deleting Its Security Descriptor |

All of them are marked **experimental**: they pass the Sigma checker, but have not been tested against real attack logs yet. Try them in a test setup first.

The report can also write a rule for you. Select a flagged entry and click **Copy Sigma rule**.
