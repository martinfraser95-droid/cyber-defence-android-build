# Windows agent cross-build source mirror

This repository contains a base64 mirror of the current Windows agent source archive from the Cyber Defence AI engineering repository.

- Mirrored source path: `windows-agent-source/windows-source.tar.gz.base64`
- Original source: `martinfraser95-droid/cyber-defence-ai/windows-source.tar.gz`
- Cross-build workflow: `.github/workflows/windows-agent-cross-build.yml`
- Latest successful cross-build: [run 1](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/runs/50743638601)

The workflow decodes the archive, restores the .NET 8 project for `win-x64`, publishes a self-contained single-file Windows executable, checks the PE header, calculates SHA-256 and uploads the artifact.

**Important:** this is a source mirror, not a second authoritative copy. When the archive in the engineering repository changes, refresh this base64 file before running a release build. A successful cross-build does not replace testing on a real Windows computer, signing, or security review.
