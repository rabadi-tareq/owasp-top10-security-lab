<#
.SYNOPSIS
  Prints a freshly signed hardened A08 webhook (body + X-Webhook-Signature) for use in requests\owasp-exploits.http.
.EXAMPLE
  .\requests\sign-webhook.ps1 -InvoiceId INV-1001 -Status Paid
#>
param(
	[string]$InvoiceId = 'INV-1001',
	[ValidateSet('Paid', 'Failed')][string]$Status = 'Paid',
	# Lab-only value from src/OwaspLab.Api/appsettings.Development.json (not a real secret).
	[string]$Secret = 'lab-only-webhook-secret-not-a-secret'
)

$body = @{
	eventId   = [guid]::NewGuid().ToString()
	invoiceId = $InvoiceId
	status    = $Status
	timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
} | ConvertTo-Json -Compress

$hmac = [System.Security.Cryptography.HMACSHA256]::new([Text.Encoding]::UTF8.GetBytes($Secret))
$signature = ([BitConverter]::ToString($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($body))) -replace '-', '').ToLowerInvariant()

"Body:      $body"
"Signature: $signature"
"curl:      curl.exe -X POST http://localhost:5000/api/hardened/a08/webhooks/payment -H `"Content-Type: application/json`" -H `"X-Webhook-Signature: $signature`" -d '$($body -replace '"','\"')'"
