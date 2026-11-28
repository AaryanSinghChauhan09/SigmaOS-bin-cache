# SigmaOS-bin-cache

SigmaOS component: **bin-cache** — content-addressed binary package cache. Ports build from source once; the payload is stored keyed by content hash + build metadata (toolchain, source revision, flags). Later installs fetch the cached binary — verified by SHA-256 and an optional detached signature record — instead of rebuilding. Atomic tmp+rename writes; corrupted entries are evicted on read.

## Structure

- `src/lib.rs` — library implementation
- `src/main.rs` — CLI entry point
- `docs/` — architecture, principles, testing, security docs

## License

GPL-3.0-or-later
## Documentation

Wiki documentation is available in the SigmaOS Wiki Staging repository:

- [SigmaOS Wiki Staging](https://github.com/AaryanSinghChauhan09/sigmaos-wiki-staging#SigmaOS-bin-cache) - Full Wiki documentation for all SigmaOS components

## See Also

Related SigmaOS **Package Management** repositories:

- [SigmaOS-build-system](../SigmaOS-build-system/README.md) — SigmaOS package build system
- [SigmaOS-ports](../SigmaOS-ports/README.md) — SigmaOS ports tree
- [SigmaOS-dkms](../SigmaOS-dkms/README.md) — SigmaOS dynamic kernel module support
- [SigmaOS-pkg-core](../SigmaOS-pkg-core/README.md) — SigmaOS package database & records
- [SigmaOS-pkg-solver](../SigmaOS-pkg-solver/README.md) — SigmaOS dependency solver
- [SigmaOS-update-system](../SigmaOS-update-system/README.md) — SigmaOS rolling-release update manager
- [SigmaOS-rollback](../SigmaOS-rollback/README.md) — SigmaOS transactional rollback manager
- [SigmaOS-atomic-root](../SigmaOS-atomic-root/README.md) — SigmaOS atomic root updates
- [SigmaOS-efi-boot](../SigmaOS-efi-boot/README.md) — SigmaOS EFI boot integration
- [SigmaOS-recovery-system](../SigmaOS-recovery-system/README.md) — SigmaOS snapshot & recovery utility
