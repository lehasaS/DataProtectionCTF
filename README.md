# THM CookieLab (ASP.NET Core CTF)

Intentionally vulnerable training target for pentesting Data Protection cookie forgery and unsafe .NET deserialization.

## Stack
- ASP.NET Core Razor Pages + Identity
- SQLite (`app.db`)
- Data Protection key ring directory: `/app/dp-keys`
- Custom DP cookie: `App.Profile`
- Vulnerable deserializer: `BinaryFormatter` (intentionally unsafe)

## Purpose Strings
- Data Protection Application Name: `THM.CookieLab`
- App.Profile purpose: `THM.App.Profile.Cookie.v1`
- Optional support purpose constant: `THM.Support.KeyExport.v1`

## Exposed Endpoints
- `GET /robots.txt`
- `GET /.well-known/security.txt` (decoy)
- `GET /.well-known/keybase.txt` (intentional key leak)
- `GET/POST /Profile` (auth required)

## `App.Profile` Plaintext Schema (inside DP)

```text
PROFILEv2
userId=<guid>
displayName=<string>
theme=<string>
blobFmt=BinaryFormatter
blob=<base64>
ver=2
kid=<string>
```

`blob` is base64 of a `BinaryFormatter` object stream.

## Intentional Vulnerability
On `GET /Profile`, the app decrypts `App.Profile` and deserializes `blob` using `BinaryFormatter.Deserialize(...)`.
This is the intended unsafe sink for the CTF.

Compatibility switches are explicitly enabled:
- `AppContext.SetSwitch("System.Runtime.Serialization.EnableUnsafeBinaryFormatterSerialization", true)`
- `AppContext.SetSwitch("Switch.System.Runtime.Serialization.SerializationGuard.AllowProcessCreation", true)`
- `<EnableUnsafeBinaryFormatterSerialization>true</EnableUnsafeBinaryFormatterSerialization>`

For Linux lab compatibility, the app also includes a controlled binder shim that maps ysoserial
`TextFormattingRunProperties` payload type metadata into a local surrogate type.

## Ysoserial Compatibility Goal
The challenge path is:
1. Enumerate cookies and identify DP-protected blobs.
2. Find leaked key material via `/.well-known/keybase.txt`.
3. Decrypt/modify/re-protect `App.Profile` with the documented purpose string.
4. Replace `blob` with an attacker-controlled serialized payload.
5. Trigger deserialization at `/Profile`.

## Local Run (when NuGet is reachable)

```bash
dotnet restore
dotnet run
```

Open the URL printed by Kestrel.

## Cookie Helper Tool (Decrypt/Encrypt DP Layer)

For troubleshooting player progress, a helper CLI is included at `scripts/dp-cookie-tool`.
It only handles the ASP.NET Core Data Protection wrapper for `App.Profile`.

Decrypt an `App.Profile` cookie:

```bash
dotnet run --project scripts/dp-cookie-tool -- \
  decrypt \
  --keybase keybase.txt \
  --cookie '<APP_PROFILE_COOKIE_VALUE>' \
  --out profile.txt
```

Encrypt plaintext back into a valid cookie:

```bash
dotnet run --project scripts/dp-cookie-tool -- \
  encrypt \
  --keybase keybase.txt \
  --input-file profile.txt \
  --out app_profile_cookie.txt
```

You can also use `--keys-dir dp-keys` instead of `--keybase keybase.txt`.

## Container Run

```bash
docker compose up --build
```

App: `http://localhost:8080`

Keys persist in `./dp-keys`, which keeps the challenge stable across rebuilds.

## Suggested Lab Hardening
- Run only in isolated CTF infrastructure.
- Keep container as non-root (already configured).
- Restrict egress at platform/network layer for "no outbound" requirement.
