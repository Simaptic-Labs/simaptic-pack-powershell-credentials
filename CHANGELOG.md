# Changelog

All notable changes to `simaptic-pack-powershell-credentials` are documented here, in the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format. Versions follow
[semver](https://semver.org): patch for a module fix, minor for a new module or
option, major for a removed or renamed module or a removed option.

## [1.1.2]

### Fixed

- `tokens` and `credential_injection` still had `from empire` imports, causing `ModuleNotFoundError` at startup. Renamed to `from simaptic`. The fix was already on main but the v1.1.1 tag predated it, so the release tarball was stale.

## [1.1.1]

### Changed

- Re-release of 1.1.0 from a merged pull request, so the bundle cut's release-origin check accepts it. No module changes.

## [1.1.0]

### Added

- New module `azure_token_cache` (`Invoke-AzureTokenCache`): extracts cached Azure/Entra ID credentials from MSAL token caches (Azure CLI, Az PowerShell, WAM Token Broker) using DPAPI decryption.
- New module `aadconnect_creds` (`Invoke-AADConnectCreds`): extracts MSOL_ sync account credentials from an Entra Connect server's local ADSync database.

### Changed

- Removed redundant `Agent` option from all module YAMLs — the server auto-injects it at task-creation time.

## [1.0.1]

### Fixed

- `DomainPasswordSpray` and `keylogger` are now marked `opsec_safe: false`: the spray risks account lockouts and writes output to disk, and the keylogger writes `keystrokes.txt`.

## [1.0.0]

### Added

- Initial release: the `powershell-credentials` modules, split from Empire core.
