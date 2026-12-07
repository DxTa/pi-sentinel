# Decision Record: Docker and Podman CLI run on host in auto and yolo

**Date**: 2026-12-04
**Status**: accepted
**Decision maker**: operator
**Consulted**: none recorded

## Context

Docker/Podman commands were forced into SRT in every mode (eb587e9). On Podman machine, /var/run/docker.sock is a symlink chain into a temp dir; SRT never granted it, so `docker version` got permission denied and `podman` failed on its tmp storage. Users in auto/yolo could not use the container CLI.

## Options considered

Fix SRT socket resolution (follow symlink chain, grant each hop, writable podman tmp): bigger, fragile per layout. Rejected. Host-run any command containing docker (e.g. `docker ps | head` with bypassCommands []): would run non-container parts unsandboxed. Rejected.

## Decision

In auto and yolo, a container daemon command runs on the host when every segment is a plain docker/docker-compose/podman call (literal words, no redirects), or the command is bypassed. Manual mode keeps SRT (podman now included). Endpoint overrides stay blocked (podman --url/--connection/--remote, CONTAINER_HOST/CONTAINER_CONNECTION added). Protected credential reads still force SRT. No new config option. Why: daemon access is already host-admin equivalent, so SRT adds little, and socket grants are fragile across Docker Desktop/Podman/Colima layouts.

## Consequences

Container CLI output is not redacted in auto/yolo. With bypassCommands [], pipes such as `docker ps | head` still go to SRT and fail. Volume mounts (`-v ~/.ssh:/x`) were never protected by SRT (daemon reads them); unchanged. Follow-up: detectExternalPaths throws EOPNOTSUPP on socket lstat (`ls -la /var/run/docker.sock` blocked).

## Related

