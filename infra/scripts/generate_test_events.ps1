# Windows version of generate_test_events.sh. Usage:
#   .\generate_test_events.ps1 -Cycles 10 -PauseSeconds 20
param(
  [int]$Cycles = 10,
  [int]$PauseSeconds = 20,
  [string]$Profile = "fyp-sandbox"
)
$ErrorActionPreference = "Stop"

Write-Host "Running as:"
aws sts get-caller-identity --profile $Profile --query Arn --output text
$answer = Read-Host "Is this the SANDBOX account? Type 'sandbox' to continue"
if ($answer -ne "sandbox") { Write-Host "Aborted."; exit 1 }

function Remove-TestUser([string]$User) {
  $keys = aws iam list-access-keys --user-name $User --profile $Profile --query "AccessKeyMetadata[].AccessKeyId" --output text 2>$null
  foreach ($k in ($keys -split "\s+" | Where-Object { $_ })) {
    aws iam delete-access-key --user-name $User --access-key-id $k --profile $Profile
  }
  aws iam delete-user --user-name $User --profile $Profile 2>$null
}

for ($i = 1; $i -le $Cycles; $i++) {
  $epoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  $user = "fyp-test-user-$epoch-$i"
  Write-Host ("[{0}] cycle {1}/{2}: {3}" -f (Get-Date).ToUniversalTime().ToString("o"), $i, $Cycles, $user)
  try {
    aws iam create-user --user-name $user --profile $Profile | Out-Null
    aws iam create-access-key --user-name $user --profile $Profile | Out-Null
  }
  finally {
    Remove-TestUser $user
  }
  Start-Sleep -Seconds $PauseSeconds
}
Write-Host "Done. Wait about 5-10 minutes, then run: python infra/scripts/measure_latency.py"
