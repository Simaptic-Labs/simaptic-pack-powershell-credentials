# Changelog

All notable changes to `empire-pack-powershell-credentials` are documented here, in the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format. Versions follow
[semver](https://semver.org): patch for a module fix, minor for a new module or
option, major for a removed or renamed module or a removed option.

## [1.0.1]

### Fixed

- `DomainPasswordSpray` and `keylogger` are now marked `opsec_safe: false`: the spray risks account lockouts and writes output to disk, and the keylogger writes `keystrokes.txt`.

## [1.0.0]

### Added

- Initial release: the `powershell-credentials` modules, split from Empire core.
