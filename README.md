#AD Security Baseline Collector
A PowerShell tool for collecting Active Directory and Windows
security-baseline information during authorized VAPT and security
assessments. It produces structured assessment evidence and collection
documentation.

Usage:

Open Command Prompt and run:
```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Path\To\Collect-ADBaseline.ps1 ^
    -ClientName "Acme Corp" -EngagementRef "SOW-2026-001" -Assessor "A. Analyst"
```
Replace the script path and engagement details with your own values.
Authorization
Run only on systems and environments you are authorized to assess. Treat
collected output as sensitive assessment evidence.
